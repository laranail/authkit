<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use BackedEnum;
use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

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

    public function begin(Request $request, TwoFactorAuthentication $twoFactor): JsonResponse
    {
        $validated = $request->validate(['password' => ['required', 'string']]);
        $user = $request->user();

        if (! $this->hasher->check($validated['password'], $user->getAuthPassword())) {
            throw ValidationException::withMessages(['password' => __('laranail/authkit::messages.incorrect_password')]);
        }

        if ($twoFactor->enabled($user)) {
            abort(409, __('laranail/authkit::messages.two_factor_already_enabled'));
        }

        $setup = $twoFactor->beginTotp($user);

        return response()->json(['status' => 'success', 'data' => $setup])->header('Cache-Control', 'no-store');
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
