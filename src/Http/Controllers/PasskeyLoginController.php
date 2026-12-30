<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers;

use Laravel\Passkeys\Actions\VerifyPasskey;
use Illuminate\Contracts\Config\Repository;
use Simtabi\Laranail\AuthKit\Actions\VerifyOwnedPasskey;
use Laravel\Passkeys\Contracts\PasskeyLoginResponse;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Laravel\Passkeys\Http\Requests\PasskeyVerificationRequest;
use Laravel\Passkeys\Http\Controllers\PasskeyLoginController as BasePasskeyLoginController;

/** Refuses a passkey whose owner is not the model the passkeys guard signs in. */
final class PasskeyLoginController extends BasePasskeyLoginController
{
    public function __construct(private readonly Repository $config) {}

    public function store(PasskeyVerificationRequest $request, VerifyPasskey $verify): PasskeyLoginResponse
    {
        $guard = (string) $this->config->get('passkeys.guard');

        return parent::store($request, new VerifyOwnedPasskey(UserModelResolver::resolve($guard)));
    }
}
