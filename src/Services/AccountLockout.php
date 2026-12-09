<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Closure;
use Throwable;
use RuntimeException;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Database\DatabaseManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Translation\Translator;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Events\AccountLocked;
use Simtabi\Laranail\AuthKit\Events\AccountUnlocked;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

final class AccountLockout
{
    public function __construct(
        private DatabaseManager $db,
        private Repository $config,
        private Dispatcher $events,
        private Translator $translator,
        private AccountKey $accountKey,
    ) {}

    public function retryAfter(Authenticatable $user, string $guard): int
    {
        if (! $this->enabled()) {
            return 0;
        }

        $key = $this->keyFor($user, $guard);
        $until = $this->guarded(fn (): mixed => $this->query()->where('account_key', $key)->value('locked_until'));

        return max(0, (int) $until - now()->getTimestamp());
    }

    public function assertUnlocked(Authenticatable $user, string $guard): void
    {
        $remaining = $this->retryAfter($user, $guard);
        if ($remaining > 0) {
            throw new TooManyRequestsHttpException($remaining, $this->translator->get(
                'laranail/authkit::messages.account_locked',
                ['seconds' => $remaining],
            ));
        }
    }

    public function recordFailure(Authenticatable $user, string $guard): int
    {
        return $this->change($user, $guard, 'failure');
    }

    /** A correct password clears failures only when the account is not currently locked. */
    public function recordSuccess(Authenticatable $user, string $guard): int
    {
        return $this->change($user, $guard, 'success');
    }

    /** Privileged callers own authorization; this service exposes no public unlock endpoint. */
    public function clear(Authenticatable $user, string $guard): void
    {
        $this->change($user, $guard, 'clear');
    }

    /** Remove retained state after account deletion, rather than creating a zeroed counter. */
    public function forget(Authenticatable $user, string $guard): void
    {
        if ($this->enabled()) {
            $key = $this->keyFor($user, $guard);
            $this->guarded(fn (): int => $this->query()->where('account_key', $key)->delete());
        }
    }

    /**
     * Stable across IPs, identifier aliases, and Eloquent guards over the same physical account.
     *
     * Retained surface: the definition moved to `Support\AccountKey`, which more than one feature
     * now needs, and this forwards to it. `AttemptEmailPasswordLogin` and `LoginRiskAssessor` call
     * it; new callers should take `AccountKey` directly.
     */
    public function keyFor(Authenticatable $user, string $guard): string
    {
        return $this->accountKey->for($user, $guard);
    }

    private function change(Authenticatable $user, string $guard, string $operation): int
    {
        if (! $this->enabled()) {
            return 0;
        }
        $key = $this->keyFor($user, $guard);
        $result = $this->guarded(fn (): array => $this->connection()->transaction(function () use ($key, $operation): array {
            // The primary key arbitrates first-use races. Keep a zeroed row after clearing so
            // concurrent success/failure updates cannot race with deletion of the counter row.
            $this->query()->insertOrIgnore(['account_key' => $key, 'failed_attempts' => 0, 'locked_until' => null]);
            $row = $this->query()->where('account_key', $key)->lockForUpdate()->first();

            // The insertOrIgnore above runs in this same transaction, so the row exists unless the
            // table is changing underneath us. Reading on through a null row is not harmless: PHP
            // warns and evaluates every attribute to null, which reads as "fresh account, no
            // failures" -- a free attempt, and a lockout that has silently stopped counting. This
            // is a security control, so the unreadable case refuses rather than granting.
            if ($row === null) {
                throw new RuntimeException(sprintf(
                    'laranail/authkit could not read the lockout counter for an account in [%s].',
                    $this->table(),
                ));
            }

            $now = now()->getTimestamp();
            $remaining = max(0, (int) $row->locked_until - $now);
            if ($remaining > 0 && $operation !== 'clear') {
                return ['retry' => $remaining, 'locked' => false, 'unlocked' => null];
            }

            $expired = $row->locked_until !== null && $remaining === 0;
            $attempts = $expired ? 0 : (int) $row->failed_attempts;
            $until = null;
            if ($operation === 'failure') {
                $attempts++;
                if ($attempts >= max(1, (int) $this->config->get('laranail.authkit.lockout.max_attempts', 100))) {
                    $until = $now + max(1, (int) $this->config->get('laranail.authkit.lockout.duration_minutes', 15)) * 60;
                }
            } else {
                $attempts = 0;
            }
            $this->query()->where('account_key', $key)->update(['failed_attempts' => $attempts, 'locked_until' => $until]);

            return [
                'retry'    => $until === null ? 0 : $until - $now,
                'locked'   => $until !== null,
                'unlocked' => $expired ? 'expired' : ($remaining > 0 && $operation === 'clear' ? 'manual' : null),
            ];
        }, 3));

        if ($result['unlocked'] !== null) {
            $this->events->dispatch(new AccountUnlocked($user::class, (string) $user->getAuthIdentifier(), $guard, $result['unlocked']));
        }
        if ($result['locked']) {
            $this->events->dispatch(new AccountLocked($user::class, (string) $user->getAuthIdentifier(), $guard));
        }

        return $result['retry'];
    }

    /**
     * Run a lockout query, and say what to do when its table is missing.
     *
     * The policy is on by default and fails closed, so an application that upgraded without
     * publishing the migration refuses every sign-in. A bare "no such table" names neither the
     * policy nor the remedy. Any other database failure is rethrown as it was, and so is the
     * original when the table check itself cannot run: either way the request is refused.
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
            return $operation();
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
                'laranail/authkit account lockout is on, but its table [%s] does not exist. Publish and run its migration '
                . '(php artisan vendor:publish --tag=laranail::authkit-lockout-migrations, then php artisan migrate), '
                . 'or set AUTHKIT_LOCKOUT_ENABLED=false until you have.',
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
        return $this->db->connection($this->config->get('laranail.authkit.lockout.connection'));
    }

    private function table(): string
    {
        return (string) $this->config->get('laranail.authkit.lockout.table', 'authkit_account_lockouts');
    }

    private function enabled(): bool
    {
        return (bool) $this->config->get('laranail.authkit.lockout.enabled', true);
    }
}
