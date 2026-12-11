<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Traits;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Foundation\Auth\EmailVerificationRequest;

/**
 * For an application's **own** registration controller: send the verification link after a
 * registration, and finish a verification the reader opened.
 *
 * Auth Kit's own registration does this through Fortify and the framework's `Registered` event,
 * whose listener sends the notification; see docs/registration.md. This trait is for a controller
 * the application wrote itself, and it composes no framework trait, for the reason
 * `Traits\AuthenticatesUsers` states: `Illuminate\Foundation\Auth\RegistersUsers` was
 * `laravel/ui`'s and is not in Laravel 13.
 *
 * **The proof is the framework's signed URL, not a code column.** `confirm()` takes an
 * `EmailVerificationRequest`, which the framework has already validated: the signature, the
 * expiry, the account's own id and a hash of its current address. A 25-character column compared
 * with `where('confirmation_code', ...)` has none of those properties -- it does not expire, it is
 * not bound to the address it was sent to, and it is one leaked log line away from being replayed
 * -- and it would need a column this package does not own. `fulfill()` raises
 * `Illuminate\Auth\Events\Verified`, which Auth Kit relays as `Events\EmailConfirmed`, so a
 * listener sees the proof without this trait dispatching anything.
 *
 * The redirect helpers are kept as they were, including the method-or-property lookup, so a host
 * controller that declared `redirectConfirmationTo` either way keeps working.
 */
trait RegistersUsers
{
    /** Where to send a reader who has just proven the address. */
    public function redirectAfterConfirmationPath(): string
    {
        return $this->resolveRedirect('redirectConfirmationTo');
    }

    /** Where to send a reader who has registered and must still prove the address. */
    public function redirectAfterRegistrationPath(): string
    {
        return $this->resolveRedirect('redirectAfterRegistrationTo');
    }

    /** Where to send a reader who asked for another link. */
    public function redirectAfterResendConfirmationPath(): string
    {
        return $this->resolveRedirect('redirectAfterResendConfirmationTo');
    }

    /**
     * Finish a verification the reader opened, and hand back to the host's own hook.
     *
     * The request is the framework's: by the time this runs the signature, the expiry and the
     * account are already checked, and `fulfill()` is a no-op on an address proven already, so a
     * link opened twice is not an error.
     */
    public function confirm(EmailVerificationRequest $request): mixed
    {
        $request->fulfill();

        return $this->confirmed($request->user());
    }

    /**
     * Send the verification link to an account that has just registered.
     *
     * Silent for a model without `MustVerifyEmail`: an application that does not verify addresses
     * has nothing to send, and raising here would make the contract a hidden requirement of
     * registering.
     */
    protected function sendConfirmationToUser(Authenticatable $user): void
    {
        if ($user instanceof MustVerifyEmail) {
            $user->sendEmailVerificationNotification();
        }
    }

    /** The host controller's hook, run once the address is proven. */
    protected function confirmed(?Authenticatable $user): mixed
    {
        return null;
    }

    /**
     * A host's `redirectXTo` method, else its property, else the host's own `redirectPath()`.
     *
     * Not named `redirectPath`: a host controller's own method of that name would take precedence
     * over a trait's, and this one takes an argument that such a host does not accept.
     *
     * The chain is the one Laravel's scaffolding used, minus its `route('login')` fallback: this
     * package does not know that a host has a route by that name, and a missing-route exception
     * thrown from inside a redirect helper reads as a bug in the package.
     */
    private function resolveRedirect(string $name): string
    {
        if (method_exists($this, $name)) {
            return (string) $this->{$name}();
        }

        if (property_exists($this, $name)) {
            return (string) $this->{$name};
        }

        return method_exists($this, 'redirectPath') ? (string) $this->redirectPath() : '/';
    }
}
