<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Events\AccountUnlocked;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/**
 * The seam in front of `Services\AccountLockout`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(AccountLockoutInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface AccountLockoutInterface
{
    /**
     * What retryAfter() answers for a lock that only a password reset lifts.
     *
     * It is above zero, so every caller that reads "more than zero" as "locked" still refuses the
     * sign-in. It is not a number of seconds: compare against it before showing a wait or setting
     * a `Retry-After` header.
     */
    public const int UNTIL_RESET = PHP_INT_MAX;

    public function retryAfter(Authenticatable $user, string $guard): int;

    public function assertUnlocked(Authenticatable $user, string $guard): void;

    /**
     * The 429 a locked account answers. A lock that lasts until a reset sends no `Retry-After`,
     * because waiting does not lift it, and its message says to reset the password.
     */
    public function lockedException(int $retryAfter): TooManyRequestsHttpException;

    public function lockedMessage(int $retryAfter): string;

    public function recordFailure(Authenticatable $user, string $guard): int;

    /** A correct password clears failures only when the account is not currently locked. */
    public function recordSuccess(Authenticatable $user, string $guard): int;

    /**
     * Lift a lock and zero the count.
     *
     * Privileged callers own authorization; this service exposes no public unlock endpoint.
     * `$reason` becomes `AccountUnlocked::$reason`: `manual` for an operator, `password_reset` and
     * `password_changed` for the two actions that bind a new password. An application with its own
     * reset flow calls this with `password_reset` once the new password is saved.
     */
    public function clear(Authenticatable $user, string $guard, string $reason = 'manual'): void;

    /** Remove retained state after account deletion, rather than creating a zeroed counter. */
    public function forget(Authenticatable $user, string $guard): void;

    /**
     * Stable across IPs, identifier aliases, and Eloquent guards over the same physical account.
     *
     * Retained surface: the definition moved to `Support\AccountKey`, which more than one feature
     * now needs, and this forwards to it. `AttemptEmailPasswordLogin` and `LoginRiskAssessor` call
     * it; new callers should take `AccountKey` directly.
     */
    public function keyFor(Authenticatable $user, string $guard): string;
}
