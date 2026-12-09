<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use BackedEnum;
use LogicException;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Illuminate\Http\JsonResponse;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeLimits;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;
use Simtabi\Laranail\AuthKit\Exceptions\OneTimeCodeDeliveryException;

final class TwoFactorManagementController
{
    public function __construct(
        private \Illuminate\Contracts\Hashing\Hasher $hasher,
    ) {}

    public function show(Request $request, TwoFactorAuthentication $twoFactor): JsonResponse
    {
        return response()->json([
            'status' => 'success',
            'data'   => [
                'method' => $request->user()->two_factor_method instanceof BackedEnum
                    ? $request->user()->two_factor_method->value
                    : ($request->user()->two_factor_method ?? 'none'),
                'enabled'                  => $twoFactor->enabled($request->user()),
                'recovery_codes_remaining' => count($twoFactor->recoveryCodes($request->user())),
            ],
        ]);
    }

    public function begin(
        Request $request,
        TwoFactorAuthentication $twoFactor,
        OneTimeCodeLimits $limits,
    ): JsonResponse {
        $validated = $request->validate([
            'password' => ['required', 'string'],
            // Absent means TOTP, so an existing client keeps working unchanged. A method the enum
            // does not hold is refused here rather than reaching the service.
            'method' => ['sometimes', 'string', Rule::enum(TwoFactorMethod::class)],
        ]);
        $user = $request->user();

        if (! $this->hasher->check($validated['password'], $user->getAuthPassword())) {
            throw ValidationException::withMessages(['password' => __('laranail/authkit::messages.incorrect_password')]);
        }

        if ($twoFactor->enabled($user)) {
            abort(409, __('laranail/authkit::messages.two_factor_already_enabled'));
        }

        $method = TwoFactorMethod::tryFrom($validated['method'] ?? TwoFactorMethod::TOTP->value);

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
        TwoFactorAuthentication $twoFactor,
        OneTimeCodeLimits $limits,
        Repository $config,
    ): JsonResponse {
        $validated = $request->validate([
            'purpose' => ['sometimes', 'string', Rule::in([
                OneTimeCodePurpose::TwoFactorEnrolment->value,
                OneTimeCodePurpose::TwoFactorStepUp->value,
            ])],
        ]);

        $user = $request->user();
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

    public function confirm(Request $request, TwoFactorAuthentication $twoFactor): JsonResponse
    {
        // The method's own code, not a written-out shape: a channel code's length is configuration.
        $validated = $request->validate(['code' => $twoFactor->codeRulesFor($request->user())]);
        $codes = $twoFactor->confirm($request->user(), $validated['code']);

        if ($codes === null) {
            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_authenticator_code')]);
        }

        return response()->json([
            'status' => 'success',
            'data'   => ['method' => 'totp', 'recovery_codes' => $codes],
        ])->header('Cache-Control', 'no-store');
    }

    public function disable(Request $request, TwoFactorAuthentication $twoFactor): JsonResponse
    {
        $user = $request->user();

        // A recovery code is accepted here too, so the bound covers both.
        $validated = $request->validate(['code' => $twoFactor->proofRulesFor($user)]);

        if (! $twoFactor->verifyStepUp($user, $validated['code'])) {
            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_authenticator_or_recovery_code')]);
        }

        $twoFactor->disable($user);

        return response()->json(['status' => 'success', 'data' => ['method' => 'none']]);
    }

    public function regenerateRecoveryCodes(Request $request, TwoFactorAuthentication $twoFactor): JsonResponse
    {
        $user = $request->user();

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
