<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\UserValidationInterface;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\ResetPasswordRequest;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;
use Laravel\Fortify\Contracts\ResetsUserPasswords as FortifyResetUserPassword;

class ResetUserPassword implements FortifyResetUserPassword
{
    public function __construct(
        private \Illuminate\Contracts\Hashing\Hasher $hasher,
        private UserValidationInterface $validation,
        private TokenIssuerRegistryInterface $issuers,
        private \Illuminate\Contracts\Events\Dispatcher $events,
        private BrowserSessionsInterface $sessions,
        private \Illuminate\Contracts\Config\Repository $config,
        private AccountLockoutInterface $lockout,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface $passwords,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface $passwordChanges,
        private \Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface $claims,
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
    public function reset($user, array $input): void
    {
        $rules = ResetPasswordRequest::rulesFor();

        // Not on an account whose address was never proven: the history there is its registrant's,
        // and the claim below forgets it.
        if (! \Simtabi\Laranail\AuthKit\Support\EmailVerification::pending($user) && ($notReused = $this->history->rule($user)) !== null) {
            $rules['password'][] = $notReused;
        }

        $this->validation->validate(
            input: $input,
            rules: $rules,
        );

        // A reset link is the first message only the address's owner can answer. On an account whose
        // address was never proven, everything already on it may be its registrant's, so the claim
        // removes it before the chosen password is written below.
        $this->claims->execute($user, \Simtabi\Laranail\AuthKit\Enums\AccountClaimProof::PasswordReset);

        // After the claim, so a password the claim wrote is never the one remembered.
        $outgoing = $this->history->outgoing($user);

        $user->getConnection()->transaction(function () use ($user, $input, $outgoing): void {
            $user->forceFill([
                'password'       => $this->hasher->make($this->passwords->normalize($input['password'])),
                'remember_token' => null,
            ])->save();

            if ($outgoing !== null) {
                $this->history->remember($user, $outgoing);
            }
        });

        $this->issuers->revokeAll($user);
        $this->emailChanges->cancel($user);

        // A reset is how someone takes an account back, so a session that survives it is the one
        // they are taking it back from. The person resetting is signed out (it is a guest route),
        // so every row is removed, not every row but one. Clearing remember_token above stops the
        // "remember me" cookies; a session on a driver without rows ends on its next request only
        // under the auth.session middleware, which docs/passwords.md says.
        if ((bool) $this->config->get('laranail.authkit.passwords.end_sessions_on_reset', true)) {
            $this->sessions->deleteOthersFor(user: $user, currentSessionId: null);
        }

        // NIST SP 800-63B-4 3.2.2: a password disabled at the failure limit stays so until it is
        // bound again, and a reset is that binding. The guard only scopes a non-Eloquent account;
        // an Eloquent one is keyed by its table and id under every guard.
        $this->lockout->clear($user, (string) $this->config->get('laranail.authkit.guard', 'web'), 'password_reset');

        // A forced change is satisfied by any new password, reset or update alike.
        $this->passwordChanges->clear($user);
        $this->chosenPasswords->record($user);

        $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\PasswordUpdated($user::class, (string) $user->getAuthIdentifier(), 'reset'));
    }
}
