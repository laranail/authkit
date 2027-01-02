<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Http\Request;
use Illuminate\Contracts\Auth\Factory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Illuminate\Contracts\Auth\CanResetPassword;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Support\ActiveGuard;
use Simtabi\Laranail\AuthKit\Support\ResetTokens;
use Laravel\Fortify\Contracts\UpdatesUserPasswords;
use Simtabi\Laranail\AuthKit\Support\SessionGuards;
use Simtabi\Laranail\AuthKit\Events\PasswordUpdated;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Support\CurrentPasswordGuesses;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\UserValidationInterface;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordHistoryInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\UpdatePasswordRequest;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

class UpdateUserPassword implements UpdatesUserPasswords
{
    public function __construct(
        private Hasher $hasher,
        private UserValidationInterface $validation,
        private TokenIssuerRegistryInterface $issuers,
        private Factory $auth,
        private Request $request,
        private BrowserSessionsInterface $sessions,
        private Dispatcher $events,
        private AccountLockoutInterface $lockout,
        private PasswordNormalizerInterface $passwords,
        private PasswordChangeRequirementsInterface $passwordChanges,
        private ChosenPasswordsInterface $chosenPasswords,
        private PasswordHistoryInterface $history,
        private ActiveGuard $activeGuard,
        private SessionGuards $sessionGuards,
        private AccountKey $accounts,
        private EmailChangeInterface $emailChanges,
        private CurrentPasswordGuesses $guesses,
        private ResetTokens $resetTokens,
    ) {}

    /**
     * @param Authenticatable&Model $user Untyped in Fortify's contract, so a native type here would
     *                                    break it. The intersection is what the body needs: getAuthIdentifier() from the contract,
     *                                    forceFill() and getKey() from the model.
     * @param array<string, mixed> $input
     */
    public function update($user, array $input, ?string $guard = null): void
    {
        // The guard of this request or mount, named on the route's auth/guest middleware; the
        // configured primary guard is only the fallback. Relying on the mutable default driver, or
        // on AuthKit::guard() directly, checked a second signed-in browser's password instead of
        // the account being updated on another guard.
        $guard ??= $this->activeGuard->resolve($this->request);

        $rules = UpdatePasswordRequest::rulesFor(guard: $guard, passwords: $this->passwords, auth: $this->auth);

        if (($notReused = $this->history->rule($user)) !== null) {
            $rules['password'][] = $notReused;
        }

        $this->validateCountingGuesses($user, $input, $rules);

        // Hashed, and handed to logoutOtherDevices() below, in the one form: the guard checks the
        // password against the hash it has just been given before it rotates anything.
        $password = $this->passwords->normalize($input['password']);

        // Read before the write: once saved, the password being replaced is gone. Remembered in the
        // same transaction, so a history that cannot be written leaves the old password in place.
        $outgoing = $this->history->outgoing($user);

        $user->getConnection()->transaction(function () use ($user, $password, $outgoing): void {
            $user->forceFill(attributes: [
                'password'       => $this->hasher->make(value: $password),
                'remember_token' => null,
            ])->save();

            if ($outgoing !== null) {
                $this->history->remember($user, $outgoing);
            }
        });

        $this->issuers->revokeAll($user);

        // A reset link mailed before the change must not undo it.
        if ($user instanceof CanResetPassword) {
            $this->resetTokens->forget($user);
        }

        // A pending address change was authorized under the old password. If the password changed
        // because the account was compromised, the proof already mailed to the new address must
        // not remain usable. Reset does the same in its own action.
        $this->emailChanges->cancel($user);

        // Rotate the remembered password hash on every browser guard signed in as this account,
        // not only the request's active guard. On a token-authenticated API request the active
        // guard is a token guard with no logoutOtherDevices(), yet a browser guard may still hold
        // a session on this request; on a web request with more than one guard the active guard
        // may be neither `web` nor the one whose session is being changed.
        $currentSessionId = $this->request->hasSession() ? $this->request->session()->getId() : null;

        foreach ($this->sessionGuards->all() as $name => $sessionGuard) {
            $sessionGuardUser = $sessionGuard->user();

            if ($sessionGuardUser === null || $this->accounts->for($sessionGuardUser, $name) !== $this->accounts->for($user, $name)) {
                continue;
            }

            // A guard can hold a model instance loaded before the password write. Hand it the
            // updated one so logoutOtherDevices() checks the replacement password, not the old
            // hash still in memory.
            if ($sessionGuardUser !== $user) {
                $sessionGuard->setUser($user);
            }

            $sessionGuard->logoutOtherDevices($password);

            // That guard proved the new password for this request, so its own browser session
            // keeps the hash just written rather than being signed out on its next request.
            if ($currentSessionId !== null) {
                $this->request->session()->put(
                    'password_hash_' . $name,
                    $sessionGuard->hashPasswordForCookie((string) $user->getAuthPassword()),
                );
            }
        }

        // logoutOtherDevices() only rotates the remembered password hash, which stops the other
        // browsers on their next request but leaves their rows in the sessions table. Those rows
        // keep the devices listed as active, so someone who changed their password precisely
        // because a laptop was stolen still sees it signed in. Remove them too -- on the API as
        // well, where there is no session guard to call and no current session to keep.
        $this->sessions->deleteOthersFor(
            user: $user,
            currentSessionId: $currentSessionId,
        );

        // A signed-in holder who proves the current password binds a new one, which lifts a lock
        // that disabled the old one (NIST SP 800-63B-4 3.2.2), as a reset does.
        $this->lockout->clear($user, $guard, 'password_changed');

        $this->passwordChanges->clear($user);
        $this->chosenPasswords->record($user);

        $this->events->dispatch(new PasswordUpdated($user::class, (string) $user->getAuthIdentifier(), 'update'));
    }

    /**
     * Validate, counting a wrong current password as a failed sign-in is counted.
     *
     * A locked holder may still change the password, since proving it here is what lifts the lock,
     * so the guesses have a budget of their own ({@see CurrentPasswordGuesses}).
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $rules
     */
    private function validateCountingGuesses(Authenticatable $user, array $input, array $rules): void
    {
        $this->guesses->assertLeft($user);

        try {
            $this->validation->validate(
                input: $input,
                rules: $rules,
                messages: UpdatePasswordRequest::messagesFor(),
                errorBag: 'updatePassword',
            );
        } catch (ValidationException $exception) {
            $current = $input['current_password'] ?? null;

            if (is_string($current) && $current !== '' && isset($exception->errors()['current_password'])) {
                $this->guesses->failed($user);
            }

            throw $exception;
        }

        $this->guesses->succeeded($user);
    }
}
