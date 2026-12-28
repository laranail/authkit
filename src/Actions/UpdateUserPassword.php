<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\Authenticatable;
use Laravel\Fortify\Contracts\UpdatesUserPasswords;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\UserValidationInterface;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\UpdatePasswordRequest;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;

class UpdateUserPassword implements UpdatesUserPasswords
{
    public function __construct(
        private \Illuminate\Contracts\Hashing\Hasher $hasher,
        private UserValidationInterface $validation,
        private TokenIssuerRegistryInterface $issuers,
        private \Illuminate\Contracts\Auth\Factory $auth,
        private \Illuminate\Http\Request $request,
        private BrowserSessionsInterface $sessions,
        private \Illuminate\Contracts\Events\Dispatcher $events,
        private AccountLockoutInterface $lockout,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface $passwords,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface $passwordChanges,
        private \Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface $chosenPasswords,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordHistoryInterface $history,
        private EmailChangeInterface $emailChanges,
    ) {}

    /**
     * @param Authenticatable&Model $user Untyped in Fortify's contract, so a native type here would
     *                                    break it. The intersection is what the body needs: getAuthIdentifier() from the contract,
     *                                    forceFill() and getKey() from the model.
     * @param array<string, mixed> $input
     */
    public function update($user, array $input): void
    {
        // The guard that authenticated this request, not the configured one. `auth:<guard>` makes
        // its guard the default for the rest of the request, so on the API this is `sanctum` and on
        // a second web guard it is that guard. Checking the configured `web` guard instead found no
        // user on every token request, so `current_password` failed and the API route could never
        // change a password.
        $guard = $this->auth->getDefaultDriver();

        $rules = UpdatePasswordRequest::rulesFor(guard: $guard, passwords: $this->passwords, auth: $this->auth);

        if (($notReused = $this->history->rule($user)) !== null) {
            $rules['password'][] = $notReused;
        }

        $this->validation->validate(
            input: $input,
            rules: $rules,
            messages: UpdatePasswordRequest::messagesFor(),
            errorBag: 'updatePassword',
        );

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

        // A pending address change was authorized under the old password. If the password changed
        // because the account was compromised, the proof already mailed to the new address must
        // not remain usable. Reset does the same in its own action.
        $this->emailChanges->cancel($user);

        $guardInstance = $this->auth->guard($guard);

        if ($guardInstance->id() === $user->getAuthIdentifier() && method_exists($guardInstance, 'logoutOtherDevices')) {
            $guardInstance->logoutOtherDevices($password);
        }

        // logoutOtherDevices() only rotates the remembered password hash, which stops the other
        // browsers on their next request but leaves their rows in the sessions table. Those rows
        // keep the devices listed as active, so someone who changed their password precisely
        // because a laptop was stolen still sees it signed in. Remove them too -- on the API as
        // well, where there is no session guard to call and no current session to keep.
        $this->sessions->deleteOthersFor(
            user: $user,
            currentSessionId: $this->request->hasSession() ? $this->request->session()->getId() : null,
        );

        // A signed-in holder who proves the current password binds a new one, which lifts a lock
        // that disabled the old one (NIST SP 800-63B-4 3.2.2), as a reset does.
        $this->lockout->clear($user, $guard, 'password_changed');

        $this->passwordChanges->clear($user);
        $this->chosenPasswords->record($user);

        $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\PasswordUpdated($user::class, (string) $user->getAuthIdentifier(), 'update'));
    }
}
