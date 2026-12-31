<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Illuminate\Auth\Events\Verified;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Actions\SendTwoFactorCode;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Exceptions\OneTimeCodeDeliveryException;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/**
 * Verify the signed-in account's address with a code, beside the signed link.
 *
 * The link still arrives as before; a code helps the person reading the mail on another device, or
 * behind a scanner that opens links before they do. Both need the account to be signed in, so the
 * person entering the code is its registrant and also reads its mailbox: verifying here marks the
 * address and nothing more. It does not claim the account, as a password reset does, because there
 * is no one else to take it from.
 */
final class EmailVerificationCodeController
{
    use ResolvesAuthenticatedUser;

    public function store(
        Request $request,
        SendTwoFactorCode $sender,
        OneTimeCodeLimitsInterface $limits,
        Repository $config,
    ): JsonResponse {
        $user = $this->verifiable($request);

        if ($user->hasVerifiedEmail()) {
            return $this->verified('email_already_verified');
        }

        $limits->assertCanSend($user, OneTimeCodePurpose::EmailVerification);

        try {
            // The address being verified, not the two-factor email attribute, which an application
            // may point elsewhere.
            $hint = $sender->execute($user, TwoFactorMethod::EMAIL, OneTimeCodePurpose::EmailVerification, $user->getEmailForVerification());
        } catch (OneTimeCodeDeliveryException $exception) {
            throw ValidationException::withMessages(['code' => $exception->getMessage()]);
        }

        $limits->recordSend($user, OneTimeCodePurpose::EmailVerification);

        return response()->json(['status' => 'success', 'data' => [
            'destination_hint'    => $hint,
            'code_expires_in'     => (int) $config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
            'resend_available_in' => (int) $config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60),
        ]], 202)->header('Cache-Control', 'no-store');
    }

    public function verify(
        Request $request,
        OneTimeCodesInterface $codes,
        OneTimeCodeIdentity $identity,
        OneTimeCodeLimitsInterface $limits,
        Dispatcher $events,
    ): JsonResponse {
        $validated = $request->validate(['code' => ['required', 'string', 'max:64']]);
        $user = $this->verifiable($request);

        if ($user->hasVerifiedEmail()) {
            return $this->verified('email_already_verified');
        }

        $limits->assertCanVerify($user);

        if (! $codes->validate($identity->for($user, OneTimeCodePurpose::EmailVerification, TwoFactorMethod::EMAIL), $validated['code'])) {
            $limits->recordVerifyFailure($user);

            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_verification_code')]);
        }

        $limits->clearVerifyFailures($user);

        if ($user->markEmailAsVerified()) {
            $events->dispatch(new Verified($user));
        }

        return $this->verified('email_verified');
    }

    private function verifiable(Request $request): MustVerifyEmail&\Illuminate\Contracts\Auth\Authenticatable
    {
        // The class that carries the contract, which may not be the signed-in one.
        $user = EmailVerification::subject($this->authenticatedUser($request));

        abort_unless($user instanceof \Illuminate\Contracts\Auth\Authenticatable, 404);

        return $user;
    }

    private function verified(string $message): JsonResponse
    {
        return response()->json(['status' => 'passed', 'data' => ['message' => __("laranail/authkit::messages.{$message}")]]);
    }
}
