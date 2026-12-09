<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

abstract class AbstractAuthController
{
    use ResolvesAuthenticatedUser;

    protected function guard(): string
    {
        return AuthKit::guard();
    }

    protected function jsonResponse(string $status, mixed $data = [], int $code = 200): JsonResponse
    {
        return response()->json(data: [
            'status' => $status,
            'data'   => $data,
        ], status: $code);
    }
}
