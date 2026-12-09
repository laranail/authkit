<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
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

    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate(['password' => ['required', 'string']]);

        $this->confirmations->confirm($request, $this->authenticatedUser($request), $validated['password']);

        return response()->json([
            'status' => 'success',
            'data'   => ['confirmed' => true, 'expires_in' => $this->remaining($request)],
        ])->header('Cache-Control', 'no-store');
    }

    private function remaining(Request $request): int
    {
        $confirmedAt = $this->confirmations->confirmedAt($request);

        return $confirmedAt === null
            ? 0
            : max(0, $confirmedAt + $this->confirmations->timeoutSeconds() - now()->getTimestamp());
    }
}
