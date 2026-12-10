<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Throwable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorChallengesInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;

/**
 * Starts the token API's two-factor challenge for an account a first factor has just identified,
 * and returns what a client needs to answer it: the `data` of the `202 mfa_required` response.
 *
 * For a sign-in that is not a password -- authkit-social-login's provider sign-in -- so it stops at
 * the challenge exactly as `Api\LoginController` does after a password, with the same body. That
 * controller still holds these steps inline; moving it onto this class changes its constructor, so
 * it is its own change. `tests/Feature/StartTwoFactorChallengeTest.php` holds the two bodies equal
 * until then.
 *
 * Sending comes after the challenge is cached, never before: a delivery failure must not stop the
 * challenge existing, and nothing here issues a token, so a failure fails closed by construction.
 */
final class StartTwoFactorChallenge
{
    public function __construct(
        private Repository $config,
        private TwoFactorAuthenticationInterface $twoFactor,
        private OneTimeCodeLimitsInterface $limits,
        private TwoFactorChallengesInterface $challenges,
    ) {}

    /**
     * @return array{challenge_token: string, expires_in: int, method: string, destination_hint?: string, code_expires_in?: int, resend_available_in?: int}
     */
    public function execute(Authenticatable $user, string $guard): array
    {
        return $this->challenges->issue($user, $guard)
            + ['method' => $this->twoFactor->methodFor($user)->value]
            + $this->sendChallengeCode($user);
    }

    /**
     * @return array{destination_hint?: string, code_expires_in?: int, resend_available_in?: int}
     */
    private function sendChallengeCode(Authenticatable $user): array
    {
        $method = $this->twoFactor->methodFor($user);

        if ($method !== TwoFactorMethod::EMAIL && $method !== TwoFactorMethod::SMS) {
            return [];
        }

        try {
            $this->limits->assertCanSend($user, OneTimeCodePurpose::TwoFactorChallenge);
            $hint = $this->twoFactor->sendCode($user, OneTimeCodePurpose::TwoFactorChallenge);
            $this->limits->recordSend($user, OneTimeCodePurpose::TwoFactorChallenge);
        } catch (Throwable) {
            // A send that is refused or fails still leaves a usable challenge: an outstanding code
            // may already be live, and a recovery code always completes it. Reporting the reason
            // would tell an unauthenticated caller about the account's delivery state, and
            // `OneTimeCodeDeliveryFailed` has already carried it to the application's listeners.
            return [];
        }

        return [
            'destination_hint'    => $hint,
            'code_expires_in'     => (int) $this->config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
            'resend_available_in' => (int) $this->config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60),
        ];
    }
}
