<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use NoDiscard;
use Throwable;
use Illuminate\Cache\RateLimiter;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Illuminate\Contracts\Translation\Translator;
use Illuminate\Contracts\Cache\Repository as Cache;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\AccountClaimProof;
use Simtabi\Laranail\AuthKit\Services\AccountLockout;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\AuthKit\Services\LoginRiskAssessor;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeLimits;
use Simtabi\Laranail\AuthKit\Support\PasswordlessOutcome;
use Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Events\PasswordlessCodeAccepted;
use Simtabi\Laranail\AuthKit\Events\PasswordlessCodeRejected;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;
use Simtabi\Laranail\AuthKit\Support\PasswordlessVerification;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\IssueTokenForUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorChallengesInterface;
use Simtabi\Laranail\AuthKit\Contracts\VerifyPasswordlessCodeInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Simtabi\Laranail\AuthKit\Contracts\CompletePasswordlessLoginInterface;

/**
 * Exchanges a code for a bearer token -- or, for an account with a factor, for a 2FA challenge.
 *
 * **A code never satisfies a second factor, and the enforcement is structural.** The only path
 * that reaches `IssueTokenForUserInterface::execute()` is the one where
 * `TwoFactorAuthentication::enabled()` is false; the other returns a challenge and no token. A code
 * sent to a registered address proves possession of that mailbox or number, which is exactly what a
 * password reset proves. If it also carried `two-factor:verified`, mailbox access would walk
 * through every route behind `laranail-authkit-two-factor` -- the whole protection a TOTP user
 * bought.
 *
 * **The lockout is honoured but never fed**, and the asymmetry is deliberate. The counter is driven
 * by *password* failures. An attacker who starts this flow against a victim's address holds a
 * challenge token, so if a wrong code recorded a failure they could burn the counter to its
 * threshold and lock the victim out of password login -- a free denial of service. Code guessing is
 * already bounded by the store's attempt budget and `OneTimeCodeLimits`, neither of which denies the
 * victim anything.
 *
 * **Risk is recorded by calling `LoginRiskAssessor::record()`, not by dispatching a `Login`
 * event.** A synthetic `Illuminate\Auth\Events\Login` would be a lie that every other package's
 * listeners act on, and it would route into this package's own lockout listener, which throws
 * mid-action.
 */
final class CompletePasswordlessLogin implements CompletePasswordlessLoginInterface, VerifyPasswordlessCodeInterface
{
    public function __construct(
        private Repository $config,
        private Cache $cache,
        private Dispatcher $events,
        private OneTimeCodesInterface $codes,
        private OneTimeCodeLimitsInterface $limits,
        private AccountLockoutInterface $lockout,
        private LoginRiskAssessorInterface $risk,
        private TwoFactorAuthenticationInterface $twoFactor,
        private TwoFactorChallengesInterface $challenges,
        private IssueTokenForUserInterface $issuer,
        private ClaimAccountInterface $claims,
        private RateLimiter $limiter,
        private Translator $translator,
    ) {}

    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function execute(string $challengeToken, string $code, ?string $ip, ?string $userAgent): PasswordlessOutcome
    {
        $verified = $this->verify($challengeToken, $code);
        $user = $verified->user;

        if ($verified->secondFactor) {
            $challenge = $this->challenges->issue($user, $verified->guard);

            // The challenge needs its own code, for its own purpose. Without this the account was
            // handed `mfa_required` and nothing to answer it with -- the codes are bound per step,
            // so the sign-in code cannot complete the challenge, which is the property that makes
            // them safe to share a store.
            //
            // For an email-factor account signing in by email code this is a second code to the
            // same mailbox for no added assurance. That cost is taken deliberately: refusing
            // same-channel sign-in at `start` needs a non-uniform response and reopens
            // enumeration, and skipping the challenge is the fail-open this class exists to
            // prevent. `docs/passwordless-login.md` recommends the pairings that avoid it.
            $challenge += $this->sendSecondFactorCode($user);

            return PasswordlessOutcome::needsSecondFactor($challenge);
        }

        // Recorded only now that the code has signed the user in. With a factor still owed, the
        // challenge endpoint records the sign-in when it completes; recording it above as well
        // counted a sign-in that might never finish, and counted a finished one twice.
        $this->risk->record($user, $verified->guard, $ip, $userAgent, successful: true);

        return PasswordlessOutcome::signedIn($this->issuer->execute(
            user: $user,
            name: 'api-passwordless',
            // Named rather than defaulted, because this is the line the class exists to protect.
            twoFactorVerified: false,
        ));
    }

    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function verify(string $challengeToken, string $code): PasswordlessVerification
    {
        $key = StartPasswordlessLogin::keyFor($challengeToken);
        $entry = $this->cache->get($key);

        if (! is_array($entry) || ! array_key_exists('identifier', $entry)) {
            $this->events->dispatch(new PasswordlessCodeRejected('challenge_expired'));

            throw ValidationException::withMessages([
                'code' => __('laranail/authkit::messages.challenge_expired'),
            ]);
        }

        $user = $entry['user_id'] === null ? null : $this->resolve($entry);

        // Both kinds of identifier run out of guesses at the same count and answer the same way;
        // bounding only the registered one would say which it is.
        $decoyBudget = $user === null ? 'authkit:one-time-code:verify-unknown:' . ($entry['budget'] ?? $entry['identifier']) : null;

        if ($user === null) {
            $this->assertDecoyCanVerify((string) $decoyBudget);
        } else {
            $this->limits->assertCanVerify($user);
        }

        // Always run, and run first, so the registered and unregistered paths issue the identical
        // queries. Its result cannot promote a decoy: `user_id` is null there, and the check below
        // does not consult this.
        $valid = $this->codes->validate((string) $entry['identifier'], $code);

        if ($user === null || ! $valid) {
            if ($user !== null) {
                // Not `AccountLockout::recordFailure()`. See the class docblock: that counter is
                // the password's, and feeding it here hands an attacker a denial of service
                // against an account they cannot otherwise touch.
                $this->limits->recordVerifyFailure($user);
            } elseif ($user === null) {
                $this->limiter->hit(
                    (string) $decoyBudget,
                    max(1, (int) $this->config->get('laranail.authkit.one_time_code.verify_window_minutes', 10)) * 60,
                );
            }

            $this->events->dispatch(new PasswordlessCodeRejected('invalid_code'));

            throw ValidationException::withMessages([
                'code' => __('laranail/authkit::messages.invalid_verification_code'),
            ]);
        }

        // After the code, so only its holder learns that the account is locked: asked first, a
        // wrong code would answer 429 for a locked account and 422 for an unregistered address.
        $this->lockout->assertUnlocked($user, (string) $entry['guard']);

        $this->cache->forget($key);
        $this->limits->clearVerifyFailures($user);

        // An emailed code proves the mailbox exactly as a reset link does, so an account whose
        // address was never proven is claimed here as it is there -- before the factor check, because
        // a factor on such an account may be its registrant's, and keeping it would hand the
        // address's owner a challenge only the registrant can answer. A text-message code proves a
        // number the registrant chose, so it claims nothing.
        if ($user instanceof Model && ($entry['channel'] ?? null) === TwoFactorMethod::EMAIL->value) {
            $this->claims->execute($user, AccountClaimProof::OneTimeCode);
        }

        $secondFactor = $this->twoFactor->enabled($user);

        $this->events->dispatch(new PasswordlessCodeAccepted(
            $user::class,
            (string) $user->getAuthIdentifier(),
            (string) ($entry['channel'] ?? ''),
            $secondFactor,
        ));

        return new PasswordlessVerification($user, (string) $entry['guard'], $secondFactor);
    }

    /** The unregistered identifier's copy of `OneTimeCodeLimits::assertCanVerify()`. */
    private function assertDecoyCanVerify(string $key): void
    {
        if (! $this->limiter->tooManyAttempts($key, max(1, (int) $this->config->get('laranail.authkit.one_time_code.verify_max_attempts', 10)))) {
            return;
        }

        $seconds = max(1, $this->limiter->availableIn($key));

        throw new TooManyRequestsHttpException($seconds, $this->translator->get(
            'laranail/authkit::messages.one_time_code_too_many',
            ['seconds' => $seconds],
        ));
    }

    /** @return array{destination_hint?: string, code_expires_in?: int} */
    private function sendSecondFactorCode(Authenticatable $user): array
    {
        // The third copy of this unwrapping, now the service's: an unknown value read as null here
        // and reads as NONE there, and both fail the check below, so the behaviour is unchanged.
        $method = $this->twoFactor->methodFor($user);

        if ($method !== TwoFactorMethod::EMAIL
            && $method !== TwoFactorMethod::SMS) {
            return [];
        }

        try {
            $hint = $this->twoFactor->sendCode($user, OneTimeCodePurpose::TwoFactorChallenge);
        } catch (Throwable) {
            // As on the password path: a recovery code still completes the challenge, and the
            // reason has already reached the application through `OneTimeCodeDeliveryFailed`.
            return [];
        }

        return [
            'destination_hint' => $hint,
            'code_expires_in'  => (int) $this->config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
        ];
    }

    /** @param array{user_id: mixed, guard: mixed} $entry */
    private function resolve(array $entry): ?Authenticatable
    {
        $model = UserModelResolver::resolve((string) $entry['guard']);

        return $model::query()->find($entry['user_id']);
    }
}
