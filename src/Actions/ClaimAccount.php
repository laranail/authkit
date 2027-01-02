<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use RuntimeException;
use Illuminate\Auth\Events\Verified;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Events\AccountClaimed;
use Simtabi\Laranail\AuthKit\Enums\AccountClaimProof;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordHistoryInterface;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface;
use Simtabi\Laranail\AuthKit\Contracts\SecurityQuestionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;

/**
 * Closes account pre-hijacking: someone registers in another person's address before they do,
 * never verifies it, and keeps a way back in.
 *
 * Until the address is proven, nothing on the account can be attributed to the address's owner:
 * the password, a passkey, a second factor, a linked provider, a signed-in browser or an issued
 * token may all be the registrant's. The first proof of the mailbox is therefore the moment the
 * account changes hands, and everything that predates it goes:
 *
 * - the password becomes one nobody knows (a reset writes the chosen one straight after);
 * - the remember token, every issued token (Sanctum's and every registered issuer's, so Passport's
 *   too), every browser session and every session-lock row;
 * - passkeys, and the second factor with its recovery codes;
 * - a pending email change, outstanding one-time codes and the retained sign-in history, which
 *   would otherwise count the registrant's devices as the owner's;
 * - anything a listener on `AccountClaimed` owns, such as authkit-social-login's linked identities.
 *
 * The row is re-read under a lock, so two proofs racing claim once, and an address verified in
 * between is left alone. `Verified` is dispatched after the commit, as the framework's own
 * verification route does.
 */
final class ClaimAccount implements ClaimAccountInterface
{
    public function __construct(
        private Hasher $hasher,
        private Repository $config,
        private Dispatcher $events,
        private TokenIssuerRegistryInterface $issuers,
        private BrowserSessionsInterface $sessions,
        private EmailChangeInterface $emailChanges,
        private LoginRiskAssessorInterface $loginRisk,
        private SessionStatesInterface $sessionStates,
        private OneTimeCodesInterface $codes,
        private OneTimeCodeIdentity $identity,
        private PasswordHistoryInterface $passwordHistory,
        private SecurityQuestionsInterface $securityQuestions,
        private ChosenPasswordsInterface $chosenPasswords,
    ) {}

    public function execute(Model&Authenticatable $user, AccountClaimProof $proof): void
    {
        if (! EmailVerification::pending($user)) {
            return;
        }

        $claimed = $user->getConnection()->transaction(function () use ($user, $proof): ?Model {
            $current = $user->newQuery()->whereKey($user->getKey())->lockForUpdate()->first();

            if (! $current instanceof Authenticatable || ! EmailVerification::pending($current)) {
                return null;
            }

            $attributes = [
                $current->getAuthPasswordName() => $this->hasher->make(bin2hex(random_bytes(32))),
                'email_verified_at'             => $current->freshTimestamp(),
            ];

            foreach (['remember_token', 'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at'] as $column) {
                if (array_key_exists($column, $current->getAttributes())) {
                    $attributes[$column] = null;
                }
            }

            if (array_key_exists('two_factor_method', $current->getAttributes())) {
                $attributes['two_factor_method'] = TwoFactorMethod::NONE->value;
            }

            if (! $current->forceFill($attributes)->save()) {
                throw new RuntimeException('The account could not be claimed.');
            }

            // Registered issuers see the live account, so Passport's tokens go with Sanctum's.
            $this->issuers->revokeAll($current);

            if ($current instanceof PasskeyUser) {
                // Soft-deleted passkeys go too.
                $current->passkeys()->getQuery()->forceDelete();
            }

            $this->sessions->deleteOthersFor($current);
            $this->sessionStates->forget($current);
            $this->emailChanges->cancel($current);
            // The passwords remembered so far were the registrant's, not the address owner's.
            $this->passwordHistory->forget($current);
            // So were the security answers.
            $this->securityQuestions->forget($current);

            // And the password is now one nobody chose, so a provider-only claim leaves an account that
            // cannot unlink its last provider until a password is chosen.
            $this->chosenPasswords->forget($current);
            $this->loginRisk->forget($current, (string) $this->config->get('laranail.authkit.guard', 'web'));

            foreach (OneTimeCodePurpose::cases() as $purpose) {
                foreach ([TwoFactorMethod::EMAIL, TwoFactorMethod::SMS] as $method) {
                    $this->codes->forget($this->identity->for($current, $purpose, $method));
                }
            }

            $this->events->dispatch(new AccountClaimed($current::class, (string) $current->getAuthIdentifier(), $proof->value));

            return $current;
        });

        if ($claimed === null) {
            return;
        }

        $user->refresh();

        // Never null here -- `pending()` passed, and it asks the same -- but said again so the
        // event's own type holds without a cast.
        $subject = EmailVerification::subject($user);

        if ($subject !== null) {
            $this->events->dispatch(new Verified($subject));
        }
    }
}
