<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Actions\SendTwoFactorCode;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Exceptions\OneTimeCodeDeliveryException;
use Simtabi\Laranail\AuthKit\Contracts\PasswordConfirmationsInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

final class ConfirmPasswordController
{
    use ResolvesAuthenticatedUser;

    public function __construct(private PasswordConfirmationsInterface $confirmations) {}

    /** Whether this credential's confirmation is still fresh, and for how long. */
    public function show(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'success',
            'data'   => [
                'confirmed'  => $this->confirmations->isFresh($request),
                'expires_in' => $this->remaining($request),
            ],
        ])->header('Cache-Control', 'no-store');
    }

    /**
     * Confirm with the password, or with a code from {@see sendCode()} for an account that has none.
     */
    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'password' => ['required_without:code', 'string'],
            'code'     => ['required_without:password', 'string', 'max:64'],
        ]);

        $user = $this->authenticatedUser($request);

        isset($validated['password'])
            ? $this->confirmations->confirm($request, $user, $validated['password'])
            : $this->confirmations->confirmWithCode($request, $user, $validated['code']);

        return response()->json([
            'status' => 'success',
            'data'   => ['confirmed' => true, 'expires_in' => $this->remaining($request)],
        ])->header('Cache-Control', 'no-store');
    }

    /**
     * Email a code that confirms in place of the password, to the account's own address.
     *
     * The same sending limits as every other code: a cooldown and a daily cap per account.
     */
    public function sendCode(
        Request $request,
        SendTwoFactorCode $sender,
        OneTimeCodeLimitsInterface $limits,
        Repository $config,
    ): JsonResponse {
        $user = $this->authenticatedUser($request);

        $limits->assertCanSend($user, OneTimeCodePurpose::PasswordConfirmation);

        try {
            $hint = $sender->execute($user, TwoFactorMethod::EMAIL, OneTimeCodePurpose::PasswordConfirmation);
        } catch (OneTimeCodeDeliveryException $exception) {
            throw ValidationException::withMessages(['code' => $exception->getMessage()]);
        }

        $limits->recordSend($user, OneTimeCodePurpose::PasswordConfirmation);

        return response()->json(['status' => 'success', 'data' => [
            'destination_hint'    => $hint,
            'code_expires_in'     => (int) $config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
            'resend_available_in' => (int) $config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60),
        ]], 202)->header('Cache-Control', 'no-store');
    }

    private function remaining(Request $request): int
    {
        $confirmedAt = $this->confirmations->confirmedAt($request);

        return $confirmedAt === null
            ? 0
            : max(0, $confirmedAt + $this->confirmations->timeoutSeconds() - now()->getTimestamp());
    }
}
