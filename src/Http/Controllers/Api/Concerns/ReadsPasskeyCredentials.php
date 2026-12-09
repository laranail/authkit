<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api\Concerns;

use Throwable;
use Webauthn\PublicKeyCredential;
use Laravel\Passkeys\Support\WebAuthn;
use Illuminate\Validation\ValidationException;

/** The credential a browser's `navigator.credentials` call produced, as both passkey ceremonies take it. */
trait ReadsPasskeyCredentials
{
    /** @return array<string, list<string>> */
    protected function credentialRules(): array
    {
        // The shape `laravel/passkeys` asks of a browser, plus the ceremony token a client returns.
        return [
            'ceremony_token'      => ['required', 'string', 'size:64'],
            'credential'          => ['required', 'array'],
            'credential.id'       => ['required', 'string'],
            'credential.rawId'    => ['required', 'string'],
            'credential.type'     => ['required', 'string', 'in:public-key'],
            'credential.response' => ['required', 'array'],
        ];
    }

    /** @param array<string, mixed> $credential */
    protected function credential(array $credential): PublicKeyCredential
    {
        try {
            return WebAuthn::fromJson(json_encode($credential, JSON_THROW_ON_ERROR), PublicKeyCredential::class);
        } catch (Throwable) {
            throw ValidationException::withMessages(['credential' => __('laranail/authkit::messages.passkey_not_accepted')]);
        }
    }

    protected function expiredCeremony(): ValidationException
    {
        return ValidationException::withMessages(['ceremony_token' => __('laranail/authkit::messages.passkey_ceremony_expired')]);
    }
}
