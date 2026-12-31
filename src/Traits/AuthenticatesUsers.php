<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Traits;

use Illuminate\Http\Request;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;

/**
 * For an application's **own** login controller: refuse a sign-in until the address is proven, and
 * send a fresh verification link while refusing.
 *
 * Auth Kit's own controllers do not use this. They go through
 * `Actions\AttemptEmailPasswordLogin`, which answers `AuthStatus::Unconfirmed` under
 * `login.require_verified_email` and carries a resend cooldown with it; see
 * docs/login.md#requiring-a-proven-email-address. This trait exists for a controller the
 * application wrote itself -- a hand-rolled one, or scaffolding from an older Laravel -- which
 * cannot reach that action's result shape.
 *
 * It composes no framework trait. `Illuminate\Foundation\Auth\AuthenticatesUsers` shipped with
 * `laravel/ui` and is not in Laravel 13, so a trait built on it does not load at all; what the
 * host controller must provide is declared below instead, which also means a host whose method
 * signatures differ fails at compile time rather than at the first sign-in.
 *
 * Three properties are deliberate:
 *
 * - **No confirmation column.** `MustVerifyEmail` is the authority, as everywhere else in this
 *   package. A model without the contract has no unproven addresses, so a host using this trait
 *   with such a model behaves exactly as it did before.
 * - **No session key and no resend route.** The refusal resends on its own, so there is nothing to
 *   remember between requests and no guest endpoint to protect. An unthrottled host controller can
 *   still be asked repeatedly; rate-limit the route, as Auth Kit's own login route is.
 * - **The password is validated first.** A refusal sent before the password proves out would tell
 *   an unauthenticated caller which addresses are registered and unverified, and would let anyone
 *   make the account's mailbox receive mail.
 */
trait AuthenticatesUsers
{
    /** The host controller's guard, as its own `guard()` already returns. */
    abstract protected function guard(): StatefulGuard;

    /**
     * The credentials the host collects from the request.
     *
     * @return array<string, mixed>
     */
    abstract protected function credentials(Request $request): array;

    /**
     * @throws ValidationException
     */
    protected function attemptLogin(Request $request): bool
    {
        $credentials = $this->credentials($request);

        // validate() resolves and checks the account without logging anybody in, so an unproven
        // address is refused having proved the password first.
        if (! $this->guard()->validate($credentials)) {
            return false;
        }

        $this->assertAddressIsProven($this->guard()->getLastAttempted());

        return $this->guard()->attempt($credentials, $request->boolean('remember'));
    }

    /**
     * @throws ValidationException
     */
    protected function assertAddressIsProven(?Authenticatable $user): void
    {
        if (! EmailVerification::pending($user)) {
            return;
        }

        // Sent through the class that has the contract, which may not be `$user`'s. Sent before the
        // refusal, so a reader who asks again has a link either way.
        EmailVerification::subject($user)?->sendEmailVerificationNotification();

        throw ValidationException::withMessages([
            'email' => [__('laranail/authkit::messages.email_unconfirmed')],
        ]);
    }
}
