<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Closure;
use Throwable;
use RuntimeException;
use Carbon\CarbonImmutable;
use Illuminate\Support\Str;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Database\DatabaseManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\Savepoint;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Illuminate\Contracts\Validation\ValidationRule;
use Simtabi\Laranail\AuthKit\Rules\UsernameNotRecentlyHeld;
use Simtabi\Laranail\AuthKit\Contracts\UsernameHistoryInterface;

/**
 * `usernames.history`, kept in authkit's own table.
 *
 * One row per released handle: the account it belonged to as a digest, the handle in clear, and when
 * it was released. The handle is in clear because the question asked of it -- "did somebody else
 * have this recently?" -- is about the handle, and a digest of it would answer only equality against
 * a guess, which is what the table is for anyway; see `UsernameHistoryInterface`.
 *
 * Off by default. On, a missing table is reported with the command that creates it rather than
 * swallowed, the way `AccountLockout` reports its own: a feature asked for and silently doing
 * nothing is worse than one that says what it needs.
 */
final readonly class UsernameHistory implements UsernameHistoryInterface
{
    /** Bounds the rows read for a timeline, however the reserve window is configured. */
    private const int MOST_CHANGES = 100;

    public function __construct(
        private Repository $config,
        private DatabaseManager $db,
        private AccountKey $accountKey,
    ) {}

    public function rule(Authenticatable $user): ?ValidationRule
    {
        return $this->enabled() ? new UsernameNotRecentlyHeld($user, $this) : null;
    }

    public function heldByAnother(string $username, Authenticatable $user): bool
    {
        if (! $this->enabled()) {
            return false;
        }

        $normalised = $this->normalise($username);

        if ($normalised === '') {
            return false;
        }

        $since = $this->reserveFloor();

        // Zero reserves nothing, as the config says. It must short-circuit here rather than drop
        // the window from the query: a query with no floor reserves every handle ever released,
        // which is the opposite of what the setting asks for.
        if ($since === null) {
            return false;
        }

        return (bool) $this->guarded(fn (): bool => $this->query()
            ->whereNull('deleted_at')
            ->where('username', $normalised)
            ->where('account_key', '!=', $this->keyFor($user))
            ->where('released_at', '>=', $since)
            ->exists());
    }

    public function remember(Authenticatable $user, string $username): void
    {
        if (! $this->enabled()) {
            return;
        }

        $normalised = $this->normalise($username);

        if ($normalised === '') {
            return;
        }

        $this->guarded(fn (): bool => $this->query()->insert([
            'account_key' => $this->keyFor($user),
            ...$this->accountKey->morph($user),
            'username'    => $normalised,
            'released_at' => CarbonImmutable::now()->getTimestamp(),
        ]));
    }

    public function changedAt(Authenticatable $user): ?array
    {
        if (! $this->enabled()) {
            return null;
        }

        /** @var list<int> $times */
        $times = $this->guarded(fn (): array => $this->query()
            ->where('account_key', $this->keyFor($user))
            ->whereNull('deleted_at')
            ->orderByDesc('released_at')
            ->limit(self::MOST_CHANGES)
            ->pluck('released_at')
            ->map(static fn (mixed $at): int => (int) $at)
            ->all());

        return array_map(static fn (int $at): CarbonImmutable => CarbonImmutable::createFromTimestamp($at), $times);
    }

    public function changeAllowedAt(Authenticatable $user): ?CarbonImmutable
    {
        $days = max(0, (int) $this->config->get('laranail.authkit.usernames.change_every_days', 0));

        if ($days === 0) {
            return null;
        }

        // Read off the account, not out of history: a cooldown is about how recently this account
        // chose a handle, which holds even with history off and with the table empty.
        $setAt = $user instanceof Model
            ? $user->getAttribute('username_set_at')
            : null;

        if ($setAt === null) {
            return null;
        }

        $allowed = CarbonImmutable::parse($setAt)->addDays($days);

        return $allowed->isFuture() ? $allowed : null;
    }

    public function forget(Authenticatable $user): void
    {
        // Not gated on `enabled()`: turning history off must not strand what it wrote, and this is
        // called where an account is deleted or claimed.
        if (! $this->installed()) {
            return;
        }

        $this->guarded(fn (): int => $this->query()->where('account_key', $this->keyFor($user))->delete());
    }

    private function enabled(): bool
    {
        return (bool) $this->config->get('laranail.authkit.usernames.history', false);
    }

    /** Whether the store's table is there, so `forget()` can run with history off and no table. */
    private function installed(): bool
    {
        try {
            return $this->connection()->getSchemaBuilder()->hasTable($this->table());
        } catch (Throwable) {
            return false;
        }
    }

    /** The oldest `released_at` still inside the reserve window, or null when nothing is reserved. */
    private function reserveFloor(): ?int
    {
        $days = max(0, (int) $this->config->get('laranail.authkit.usernames.reserve_days', 30));

        return $days === 0 ? null : CarbonImmutable::now()->subDays($days)->getTimestamp();
    }

    /** Compared and stored lowercased, so `@Ama` and `@ama` are one handle. */
    private function normalise(string $username): string
    {
        return Str::lower(trim($username));
    }

    private function keyFor(Authenticatable $user): string
    {
        return $this->accountKey->for($user, (string) $this->config->get('laranail.authkit.guard', 'web'));
    }

    /**
     * Run a statement, and report a missing table with the command that creates it.
     *
     * Inside a savepoint, as `AccountLockout` does: a statement expected to fail must not abort the
     * caller's transaction, and this is called from inside the one that writes the new username.
     *
     * @template TResult
     *
     * @param Closure(): TResult $operation
     *
     * @return TResult
     */
    private function guarded(Closure $operation): mixed
    {
        try {
            return Savepoint::around($this->connection(), $operation);
        } catch (QueryException $exception) {
            try {
                $missing = ! $this->connection()->getSchemaBuilder()->hasTable($this->table());
            } catch (Throwable) {
                throw $exception;
            }

            if (! $missing) {
                throw $exception;
            }

            throw new RuntimeException(sprintf(
                'laranail/authkit username history is on, but its table [%s] does not exist. Run php artisan migrate; '
                . 'with AUTHKIT_RUN_MIGRATIONS=false, publish the migration first '
                . '(php artisan vendor:publish --tag=laranail::authkit-table-migrations). '
                . 'Or set AUTHKIT_USERNAMES_HISTORY=false until you have.',
                $this->table(),
            ), previous: $exception);
        }
    }

    private function query(): Builder
    {
        return $this->connection()->table($this->table());
    }

    private function connection(): Connection
    {
        return $this->db->connection($this->config->get('laranail.authkit.usernames.connection'));
    }

    private function table(): string
    {
        return (string) $this->config->get('laranail.authkit.usernames.table', 'authkit_username_history');
    }
}
