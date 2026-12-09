<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

final class EmailChangeController
{
    use ResolvesAuthenticatedUser;

    public function show(Request $request, EmailChangeInterface $changes): JsonResponse
    {
        return response()->json(['status' => 'success', 'data' => ['pending' => $changes->pending($this->authenticatedUserModel($request))]])->header('Cache-Control', 'no-store');
    }

    public function store(Request $request, EmailChangeInterface $changes): JsonResponse
    {
        $input = $request->validate(['email' => ['required', 'string', 'email', 'max:255']]);
        $changes->request($this->authenticatedUserModel($request), $input['email']);

        return $this->show($request, $changes);
    }

    public function verify(Request $request, EmailChangeInterface $changes): JsonResponse
    {
        $input = $request->validate(['token' => ['required', 'string', 'size:64']]);
        $changes->confirm($this->authenticatedUserModel($request), $input['token']);

        return $this->show($request, $changes);
    }

    public function destroy(Request $request, EmailChangeInterface $changes): JsonResponse
    {
        $changes->cancel($this->authenticatedUserModel($request));

        return $this->show($request, $changes);
    }
}
