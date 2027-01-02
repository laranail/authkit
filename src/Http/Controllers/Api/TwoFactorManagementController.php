<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use LogicException;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Illuminate\Http\JsonResponse;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\AuthKit\Exceptions\OneTimeCodeDeliveryException;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

final class TwoFactorManagementController
{
    use ResolvesAuthenticatedUser;

    public function __construct(
        private Hasher $hasher,
    ) {}

    public function show(Request $request, TwoFactorAuthenticationInterface $twoFactor): JsonResponse
    {
        $user = $this->authenticatedUser($request);

        return response()->json([
            'status' => 'success',
            'data'   => [
                // The service owns the column; it reads it through one duck-typed accessor and
                // returns a case, so neither the enum-unwrapping nor a raw property read belongs here.
                'method'                   => $twoFactor->methodFor($user)->value,
                'enabled'                  => $twoFactor->enabled($user),
                'recovery_codes_remaining' => count($twoFactor->recoveryCodes($user)),
            ],
        ]);
    }

    public function begin(
        Request $request,
        TwoFactorAuthenticationInterface $twoFactor,
        OneTimeCodeLimitsInterface $limits,
        PasswordNormalizerInterface $passwords,
        AccountLockoutInterface $lockout,
        Repository $config,
    ): JsonResponse {
        $validated = $request->validate([
            'password' => ['required', 'string'],
            // Absent means TOTP, so an existing client keeps working unchanged. A method the enum
            // does not hold is refused here rather than reaching the service.
            'method' => ['sometimes', 'string', Rule::enum(TwoFactorMethod::class)],
        ]);
        $user = $this->authenticatedUser($request);

        // As a password confirmation: a locked account is refused before the hash is looked at,
        // and a wrong password counts toward lockout.
        $guard = (string) $config->get('laranail.authkit.guard', 'web');
        $lockout->assertUnlocked($user, $guard);

        // With Unicode normalisation off, the check is the hasher's, exactly as before it existed.
        $matches = $passwords->enabled()
            ? $passwords->matchingForm($validated['password'], $user->getAuthPassword()) !== null
            : $this->hasher->check($validated['password'], $user->getAuthPassword());

        if (! $matches) {
            $retryAfter = $lockout->recordFailure($user, $guard);

            if ($retryAfter > 0) {
                throw $lockout->lockedException($retryAfter);
            }

            throw ValidationException::withMessages(['password' => __('laranail/authkit::messages.incorrect_password')]);
        }

        if ($twoFactor->enabled($user)) {
            abort(409, __('laranail/authkit::messages.two_factor_already_enabled'));
        }

        // `from()`: the rule above already refused anything the enum does not hold.
        $method = TwoFactorMethod::from($validated['method'] ?? TwoFactorMethod::TOTP->value);

        if ($method === TwoFactorMethod::TOTP || $method === TwoFactorMethod::NONE) {
            return response()->json([
                'status' => 'success',
                'data'   => $twoFactor->beginTotp($user) + ['method' => TwoFactorMethod::TOTP->value],
            ])->header('Cache-Control', 'no-store');
        }

        $limits->assertCanSend($user, OneTimeCodePurpose::TwoFactorEnrolment);

        try {
            $setup = $twoFactor->beginChannel($user, $method);
        } catch (OneTimeCodeDeliveryException $exception) {
            // 422, not 500: no destination and no channel are both configuration the application
            // owns, and neither is an error the user can act on beyond choosing another method.
            throw ValidationException::withMessages(['method' => $exception->getMessage()]);
        } catch (LogicException $exception) {
            throw ValidationException::withMessages(['method' => $exception->getMessage()]);
        }

        $limits->recordSend($user, OneTimeCodePurpose::TwoFactorEnrolment);

        return response()->json(['status' => 'success', 'data' => $setup])->header('Cache-Control', 'no-store');
    }

    /**
     * Send another code for a step already under way: an enrolment, or a step-up.
     *
     * No separate invalidation: the store replaces an identifier's previous code, so a resend is
     * idempotent by construction.
     */
    public function sendCode(
        Request $request,
        TwoFactorAuthenticationInterface $twoFactor,
        OneTimeCodeLimitsInterface $limits,
        Repository $config,
    ): JsonResponse {
        $validated = $request->validate([
            'purpose' => ['sometimes', 'string', Rule::in([
                OneTimeCodePurpose::TwoFactorEnrolment->value,
                OneTimeCodePurpose::TwoFactorStepUp->value,
            ])],
        ]);

        $user = $this->authenticatedUser($request);
        $purpose = OneTimeCodePurpose::from($validated['purpose'] ?? OneTimeCodePurpose::TwoFactorStepUp->value);

        $limits->assertCanSend($user, $purpose);

        try {
            $hint = $twoFactor->sendCode($user, $purpose);
        } catch (OneTimeCodeDeliveryException|LogicException $exception) {
            throw ValidationException::withMessages(['method' => $exception->getMessage()]);
        }

        $limits->recordSend($user, $purpose);

        return response()->json(['status' => 'success', 'data' => [
            'destination_hint'    => $hint,
            'code_expires_in'     => (int) $config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
            'resend_available_in' => (int) $config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60),
        ]])->header('Cache-Control', 'no-store');
    }

    public function confirm(Request $request, TwoFactorAuthenticationInterface $twoFactor): JsonResponse
    {
        // The method's own code, not a written-out shape: a channel code's length is configuration.
        $user = $this->authenticatedUser($request);
        $validated = $request->validate(['code' => $twoFactor->codeRulesFor($user)]);
        $codes = $twoFactor->confirm($user, $validated['code']);

        if ($codes === null) {
            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_authenticator_code')]);
        }

        return response()->json([
            'status' => 'success',
            'data'   => ['method' => 'totp', 'recovery_codes' => $codes],
        ])->header('Cache-Control', 'no-store');
    }

    public function disable(Request $request, TwoFactorAuthenticationInterface $twoFactor): JsonResponse
    {
        $user = $this->authenticatedUser($request);

        // A recovery code is accepted here too, so the bound covers both.
        $validated = $request->validate(['code' => $twoFactor->proofRulesFor($user)]);

        if (! $twoFactor->verifyStepUp($user, $validated['code'])) {
            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_authenticator_or_recovery_code')]);
        }

        $twoFactor->disable($user);

        return response()->json(['status' => 'success', 'data' => ['method' => 'none']]);
    }

    public function regenerateRecoveryCodes(Request $request, TwoFactorAuthenticationInterface $twoFactor): JsonResponse
    {
        $user = $this->authenticatedUser($request);

        // A recovery code is accepted here too, so the bound covers both.
        $validated = $request->validate(['code' => $twoFactor->proofRulesFor($user)]);

        if (! $twoFactor->verifyStepUp($user, $validated['code'])) {
            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_authenticator_or_recovery_code')]);
        }

        return response()->json([
            'status' => 'success',
            'data'   => ['recovery_codes' => $twoFactor->rotateRecoveryCodes($user)],
        ])->header('Cache-Control', 'no-store');
    }
}
