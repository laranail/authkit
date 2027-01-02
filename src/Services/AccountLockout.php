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
use Simtabi\Laranail\AuthKit\Support\Savepoint;
use Illuminate\Contracts\Translation\Translator;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Events\AccountLocked;
use Simtabi\Laranail\AuthKit\Events\AccountUnlocked;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

final class AccountLockout implements AccountLockoutInterface
{
    /**
     * How `locked_until` stores a lock with no expiry. A timed lock stores a Unix time in the
     * future, which is never zero, so the two cannot be confused. The terms are fixed when the
     * lock is made: changing `duration_minutes` or `max_attempts` later neither lifts nor
     * shortens a lock already in place.
     */
    private const int NO_EXPIRY = 0;

    public function __construct(
        private DatabaseManager $db,
        private Repository $config,
        private Dispatcher $events,
        private Translator $translator,
        private AccountKey $accountKey,
        private \Simtabi\Laranail\AuthKit\Support\GuardPolicy $policy,
    ) {}

    public function retryAfter(Authenticatable $user, string $guard): int
    {
        if (! $this->enabled()) {
            return 0;
        }

        return $this->retryAfterKey($this->keyFor($user, $guard));
    }

    public function retryAfterUnknownIdentifier(string $identifier, string $guard): int
    {
        if (! $this->enabled()) {
            return 0;
        }

        return $this->retryAfterKey($this->accountKey->forUnknownIdentifier($identifier, $guard));
    }

    public function assertUnlocked(Authenticatable $user, string $guard): void
    {
        $remaining = $this->retryAfter($user, $guard);
        if ($remaining > 0) {
            throw $this->lockedException($remaining);
        }
    }

    /**
     * The 429 a locked account answers. A lock that lasts until a reset sends no `Retry-After`,
     * because waiting does not lift it, and its message says to reset the password.
     */
    public function lockedException(int $retryAfter): TooManyRequestsHttpException
    {
        return new TooManyRequestsHttpException(
            $retryAfter === self::UNTIL_RESET ? null : $retryAfter,
            $this->lockedMessage($retryAfter),
        );
    }

    public function lockedMessage(int $retryAfter): string
    {
        return $retryAfter === self::UNTIL_RESET
            ? $this->translator->get('laranail/authkit::messages.account_locked_until_reset')
            : $this->translator->get('laranail/authkit::messages.account_locked', ['seconds' => $retryAfter]);
    }

    public function recordFailure(Authenticatable $user, string $guard): int
    {
        return $this->change($user, $guard, 'failure');
    }

    public function recordUnknownIdentifierFailure(string $identifier, string $guard): int
    {
        if (! $this->enabled()) {
            return 0;
        }

        return $this->changeForKey(
            key: $this->accountKey->forUnknownIdentifier($identifier, $guard),
            operation: 'failure',
            user: null,
            guard: $guard,
        );
    }

    /** A correct password clears failures only when the account is not currently locked. */
    public function recordSuccess(Authenticatable $user, string $guard): int
    {
        return $this->change($user, $guard, 'success');
    }

    /**
     * Lift a lock and zero the count.
     *
     * Privileged callers own authorization; this service exposes no public unlock endpoint.
     * `$reason` becomes `AccountUnlocked::$reason`: `manual` for an operator, `password_reset` and
     * `password_changed` for the two actions that bind a new password. An application with its own
     * reset flow calls this with `password_reset` once the new password is saved.
     */
    public function clear(Authenticatable $user, string $guard, string $reason = 'manual'): void
    {
        $this->change($user, $guard, 'clear', $reason);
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

    private function retryAfterKey(string $key): int
    {
        $until = $this->guarded(fn (): mixed => $this->query()->where('account_key', $key)->value('locked_until'));

        return $this->remaining($until, now()->getTimestamp());
    }

    private function change(Authenticatable $user, string $guard, string $operation, string $reason = 'manual'): int
    {
        if (! $this->enabled()) {
            return 0;
        }

        return $this->changeForKey(
            key: $this->keyFor($user, $guard),
            operation: $operation,
            user: $user,
            guard: $guard,
            reason: $reason,
        );
    }

    /**
     * Apply one counter mutation to an opaque account key.
     *
     * `$user` is null for a decoy lockout on an identifier that resolved no account. No
     * `AccountLocked` or `AccountUnlocked` event is emitted then: both events carry a user type
     * and id, and there is no account to name. A decoy otherwise uses the same transaction,
     * threshold, duration and storage as a real account's counter.
     */
    private function changeForKey(string $key, string $operation, ?Authenticatable $user, string $guard, string $reason = 'manual'): int
    {
        $result = $this->guarded(fn (): array => $this->connection()->transaction(function () use ($key, $operation, $user, $reason, $guard): array {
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
            $remaining = $this->remaining($row->locked_until, $now);
            if ($remaining > 0 && $operation !== 'clear') {
                return ['retry' => $remaining, 'locked' => false, 'unlocked' => null];
            }

            // Only a timed lock can expire; one with no expiry is still active here.
            $expired = $row->locked_until !== null && $remaining === 0;
            $attempts = $expired ? 0 : (int) $row->failed_attempts;
            $until = null;
            $retry = 0;
            if ($operation === 'failure') {
                $attempts++;
                if ($attempts >= ($this->policy->limit(\Simtabi\Laranail\AuthKit\Enums\PolicySetting::LockoutMaxAttempts, $guard) ?? 100)) {
                    // NIST SP 800-63B-4 3.2.2: at the limit the password is disabled until it is
                    // bound again, which here is a reset or a change. A duration is the opt-in
                    // departure, a lock that lifts by time and restarts the count.
                    $minutes = $this->config->get('laranail.authkit.guard_policies.' . $guard . '.lockout.duration_minutes')
                        ?? $this->config->get('laranail.authkit.lockout.duration_minutes');
                    $until = $minutes === null ? self::NO_EXPIRY : $now + max(1, (int) $minutes) * 60;
                    $retry = $minutes === null ? self::UNTIL_RESET : $until - $now;
                }
            } else {
                $attempts = 0;
            }
            $this->query()->where('account_key', $key)->update([
                'failed_attempts' => $attempts,
                'locked_until'    => $until,
                ...($user === null ? [] : $this->accountKey->morph($user)),
            ]);

            return [
                'retry'    => $retry,
                'locked'   => $until !== null,
                'unlocked' => $expired ? 'expired' : ($remaining > 0 && $operation === 'clear' ? $reason : null),
            ];
        }, 3));

        if ($user !== null && $result['unlocked'] !== null) {
            $this->events->dispatch(new AccountUnlocked($user::class, (string) $user->getAuthIdentifier(), $guard, $result['unlocked']));
        }
        if ($user !== null && $result['locked']) {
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
     * On PostgreSQL the query runs in a savepoint when a caller's transaction is open (account
     * deletion holds one), so the failed statement cannot abort that transaction before the table
     * check below has run.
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
                'laranail/authkit account lockout is on, but its table [%s] does not exist. Run php artisan migrate; '
                . 'with AUTHKIT_RUN_MIGRATIONS=false, publish the migration first '
                . '(php artisan vendor:publish --tag=laranail::authkit-lockout-migrations). '
                . 'Or set AUTHKIT_LOCKOUT_ENABLED=false until you have.',
                $this->table(),
            ), previous: $exception);
        }
    }

    /** Seconds left on a stored lock, UNTIL_RESET for one with no expiry, or 0 when none is active. */
    private function remaining(mixed $lockedUntil, int $now): int
    {
        if ($lockedUntil === null) {
            return 0;
        }

        return (int) $lockedUntil === self::NO_EXPIRY ? self::UNTIL_RESET : max(0, (int) $lockedUntil - $now);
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
