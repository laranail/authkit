<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions\Fortify;

use Illuminate\Http\Request;
use Laravel\Fortify\Fortify;
use Laravel\Fortify\LoginRateLimiter;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;
use Laravel\Fortify\Actions\AttemptToAuthenticate as FortifyAttemptToAuthenticate;

/**
 * Fortify's own sign-in step, as authkit's password options need it.
 *
 * Bound in place of Fortify's class, so an explicitly mounted `POST /login` checks a password the
 * way `AttemptEmailPasswordLogin` does: with `passwords.normalize_unicode` on,
 * the normalised form first and the form as received second, moving a hash of the latter onto the
 * former; and with `passwords.require_change_when_breached` on, flagging a breached password once it
 * has signed in. With both off it does exactly what Fortify's does. An application's own
 * `Fortify::authenticateUsing()` callback is left entirely to Fortify.
 */
final class AttemptToAuthenticate extends FortifyAttemptToAuthenticate
{
    public function __construct(
        StatefulGuard $guard,
        LoginRateLimiter $limiter,
        private PasswordNormalizerInterface $passwords,
        private PasswordChangeRequirementsInterface $passwordChanges,
        private AccountStatusInterface $accounts,
    ) {
        parent::__construct($guard, $limiter);
    }

    /**
     * @param Request $request
     * @param callable $next
     *
     * @return mixed
     */
    public function handle($request, $next)
    {
        if (Fortify::$authenticateUsingCallback) {
            return parent::handle($request, $next);
        }

        $credentials = $request->only(Fortify::username(), 'password');
        $password = (string) ($credentials['password'] ?? '');

        if ($this->passwords->enabled() && method_exists($this->guard, 'getProvider')) {
            $provider = $this->guard->getProvider();
            $user = $provider->retrieveByCredentials($credentials);

            if ($user !== null) {
                // The form the stored hash now matches, so the guard checks it once and fires its
                // events once. A wrong password keeps the form as received, as Fortify would send.
                $credentials['password'] = $this->passwords->signInForm($provider, $user, $credentials) ?? $password;
            }
        }

        if ($this->guard->attempt($credentials, $request->boolean('remember'))) {
            $user = $this->guard->user();

            // Fortify's pipeline signs the browser in itself rather than through LoginUserInterface,
            // so the account's status is asked here too. A disabled account that knew its password
            // is signed straight back out and told why: the password was right, so nothing is
            // disclosed to someone who did not already know it.
            if ($user !== null && ! $this->accounts->canSignIn($user)) {
                $this->guard->logout();

                throw ValidationException::withMessages([
                    Fortify::username() => [__('laranail/authkit::messages.account_unavailable')],
                ]);
            }

            if ($user !== null) {
                $this->passwordChanges->flagIfBreached($user, $password);
            }

            return $next($request);
        }

        $this->throwFailedAuthenticationException($request);
    }
}
