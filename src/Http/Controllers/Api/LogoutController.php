<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Contracts\LogoutUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractLogoutController;

class LogoutController extends AbstractLogoutController
{
    public function __construct(
        private TokenIssuerRegistryInterface $issuers,
        private \Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface $sessions,
    ) {}

    public function __invoke(Request $request, LogoutUserInterface $action): JsonResponse
    {
        $user = $request->user();
        // Before the token goes: its state is keyed on it.
        $this->sessions->end($request);
        $action->execute(guard: $this->guard());
        if ($user !== null) {
            $this->issuers->revokeCurrent($user);
        }

        return $this->jsonResponse(status: 'success', data: [
            'message' => __('laranail/authkit::messages.logged_out'),
        ]);
    }

    protected function guard(): string
    {
        return AuthKit::guard();
    }

    protected function loggedOut(Request $request): JsonResponse
    {
        if ($request->user() !== null) {
            $this->issuers->revokeCurrent($request->user());
        }

        return response()->json([
            'status' => 'logged_out',
        ]);
    }
}
