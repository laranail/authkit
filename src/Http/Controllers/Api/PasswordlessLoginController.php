<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;
use Simtabi\Laranail\AuthKit\Contracts\StartPasswordlessLoginInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\StartPasswordlessLoginRequest;
use Simtabi\Laranail\AuthKit\Contracts\CompletePasswordlessLoginInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\CompletePasswordlessLoginRequest;

final class PasswordlessLoginController
{
    /**
     * Always 202, always the same body.
     *
     * Not 200: nothing has been authenticated, and a code may still be in flight. The body carries
     * no destination hint -- see `Support\PasswordlessChallenge` for why that differs from the
     * two-factor challenge, which has a proved password behind it.
     */
    public function start(StartPasswordlessLoginRequest $request, StartPasswordlessLoginInterface $start): JsonResponse
    {
        $challenge = $start->execute($request->identifier(), $request->channel());

        return response()->json([
            'status' => 'code_sent',
            'data'   => $challenge->toArray(),
        ], 202)->header('Cache-Control', 'no-store');
    }

    public function verify(
        CompletePasswordlessLoginRequest $request,
        CompletePasswordlessLoginInterface $complete,
        UserPresenterInterface $presenter,
    ): JsonResponse {
        $validated = $request->validated();

        $outcome = $complete->execute(
            (string) $validated['challenge_token'],
            (string) $validated['code'],
            $request->ip(),
            $request->userAgent(),
        );

        if ($outcome->requiresSecondFactor()) {
            // The same shape, the same cache namespace and the same endpoint as a password login's
            // challenge, so a client needs one implementation of the second-factor step.
            return response()->json([
                'status' => 'mfa_required',
                'data'   => $outcome->twoFactor,
            ], 202)->header('Cache-Control', 'no-store');
        }

        $token = $outcome->signedInToken();

        return response()->json([
            'status' => 'success',
            // Resolved once: the accessor validates, so calling it twice validates twice.
            'data' => ['token' => $token->token, 'user' => $presenter->present($token->user)],
        ])->header('Cache-Control', 'no-store');
    }
}
