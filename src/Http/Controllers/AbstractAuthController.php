<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\ActiveGuard;
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

abstract class AbstractAuthController
{
    use ResolvesAuthenticatedUser;

    protected function guard(): string
    {
        // @facade-call-exempt: Abstract controllers are extended by sibling packages with constructors of their own; a constructor dependency would break them.
        return app(ActiveGuard::class)->resolve();
    }

    /**
     * The account as every response presents it, without its stored credentials.
     *
     * @return array<string, mixed>
     */
    protected function presentUser(Authenticatable $user): array
    {
        // @facade-call-exempt: An abstract base extended by controllers with constructors of their own, here and in the sibling packages; a constructor parameter would break every one of them.
        return app(UserPresenterInterface::class)->present($user);
    }

    protected function jsonResponse(string $status, mixed $data = [], int $code = 200): JsonResponse
    {
        return response()->json(data: [
            'status' => $status,
            'data'   => $data,
        ], status: $code);
    }
}
