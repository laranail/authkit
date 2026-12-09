<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

final class UserController
{
    use ResolvesAuthenticatedUser;

    /** The signed-in account, in the shape every other endpoint returns it. */
    public function show(Request $request, UserPresenterInterface $presenter): JsonResponse
    {
        return response()->json([
            'status' => 'success',
            'data'   => ['user' => $presenter->present($this->authenticatedUser($request))],
        ])->header('Cache-Control', 'no-store');
    }
}
