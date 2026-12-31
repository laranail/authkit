<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use SensitiveParameter;
use Simtabi\Laranail\AuthKit\Enums\SessionVerdict;

/**
 * The life of one signed-in credential -- a Sanctum token, or a browser session -- after sign-in:
 * whether it is locked, how long it may live, and how many an account may hold.
 *
 * A lock does not sign out. The credential stays valid, but routes behind the
 * `laranail-authkit-unlocked` middleware refuse it until the password is given again.
 */
interface SessionStatesInterface
{
    /**
     * Decide the request, recording it as activity when it is allowed.
     *
     * Locks the credential when it has been idle for `sessions.idle_lock_minutes`, and ends it
     * (revoking the token, or signing the browser out) once `sessions.absolute_lifetime_minutes`
     * have passed since sign-in.
     */
    public function inspect(Request $request): SessionVerdict;

    /**
     * A browser has just signed in: start its state afresh, so its lifetime counts from now and
     * nothing carries over from an account signed in before it in the same browser.
     *
     * `$guard` is the one that signed in, so another guard's state is left alone.
     */
    public function signedIn(Request $request, ?string $guard = null): void;

    /** Lock the request's credential now, at the client's request. */
    public function lock(Request $request): void;

    /**
     * Unlock the request's credential with the account's password.
     *
     * A wrong password counts toward account lockout. Returns `Expired`, having ended the
     * credential, when its absolute lifetime has passed, which no password extends.
     */
    public function unlock(Request $request, Authenticatable $user, #[SensitiveParameter] string $password): SessionVerdict;

    /**
     * Unlock with a code emailed for password confirmation, for an account with no password of its
     * own. Same outcomes as {@see unlock()}.
     */
    public function unlockWithCode(Request $request, Authenticatable $user, #[SensitiveParameter] string $code): SessionVerdict;

    /** @return array{locked: bool, idle_lock_minutes: int|null, locks_in: int|null, expires_in: int|null} */
    public function status(Request $request): array;

    /** Forget the request's credential, as logout does. */
    public function end(Request $request): void;

    /** Forget every credential of an account, as account deletion does. */
    public function forget(Authenticatable $user): void;

    /**
     * Revoke the account's least recently used tokens beyond `sessions.max_per_account`.
     *
     * @return int the number of tokens revoked
     */
    public function enforceTokenCap(Authenticatable $user): int;

    /**
     * Sign out the account's least recently active browsers beyond `sessions.max_per_account`,
     * leaving room for the sign-in under way. Only the `database` session driver keeps the rows.
     *
     * @return int the number of sessions ended
     */
    public function enforceBrowserSessionCap(Authenticatable $user): int;
}
