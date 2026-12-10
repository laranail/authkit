<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Enums\SessionVerdict;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/** Lock the signed-in token or session on request, read whether it is locked, and unlock it. */
final class SessionLockController
{
    use ResolvesAuthenticatedUser;

    public function __construct(private SessionStatesInterface $sessions) {}

    public function show(Request $request): JsonResponse
    {
        return response()->json(['status' => 'success', 'data' => $this->sessions->status($request)])
            ->header('Cache-Control', 'no-store');
    }

    public function store(Request $request): JsonResponse
    {
        $this->authenticatedUser($request);
        $this->sessions->lock($request);

        return response()->json(['status' => 'success', 'data' => $this->sessions->status($request)]);
    }

    public function unlock(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'password' => ['required_without:code', 'string'],
            'code'     => ['required_without:password', 'string', 'max:64'],
        ]);
        $user = $this->authenticatedUser($request);

        $verdict = isset($validated['password'])
            ? $this->sessions->unlock($request, $user, $validated['password'])
            : $this->sessions->unlockWithCode($request, $user, $validated['code']);

        if ($verdict === SessionVerdict::Expired) {
            return response()->json([
                'status' => 'failed',
                'data'   => ['reason' => 'session_expired', 'message' => __('laranail/authkit::messages.session_expired')],
            ], 401);
        }

        return response()->json(['status' => 'success', 'data' => $this->sessions->status($request)]);
    }
}
