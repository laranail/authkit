<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Laravel\Passkeys\Passkeys;
use Illuminate\Http\JsonResponse;
use Laravel\Passkeys\Support\WebAuthn;
use Illuminate\Contracts\Config\Repository;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Webauthn\PublicKeyCredentialRequestOptions;
use Simtabi\Laranail\AuthKit\Support\PasskeyOwners;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Laravel\Passkeys\Actions\GenerateVerificationOptions;
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;
use Simtabi\Laranail\AuthKit\Contracts\IssueTokenForUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasskeyCeremoniesInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Api\Concerns\ReadsPasskeyCredentials;

/**
 * Sign in with a passkey and receive a token: the two requests of a WebAuthn assertion, for a client
 * with no session.
 *
 * The token carries `two-factor:verified`. A passkey is a multi-factor cryptographic authenticator:
 * the options require user verification, so the authenticator checked a PIN or biometric before it
 * signed, on top of holding the key -- NIST SP 800-63B-4 accepts that alone at AAL2. Fortify's
 * session login takes the same view and skips the two-factor challenge.
 */
final class PasskeyLoginController
{
    use ReadsPasskeyCredentials;

    public function __construct(private PasskeyCeremoniesInterface $ceremonies) {}

    public function options(GenerateVerificationOptions $generate): JsonResponse
    {
        // No account is named, so the options say nothing about who is registered: the
        // authenticator offers whatever discoverable credential it holds for this site.
        $options = $generate();

        return response()->json([
            'status' => 'success',
            'data'   => ['options' => WebAuthn::toBrowserArray($options)] + $this->ceremonies->begin('login', WebAuthn::toJson($options)),
        ])->header('Cache-Control', 'no-store');
    }

    public function store(
        Request $request,
        VerifyPasskey $verify,
        IssueTokenForUserInterface $issuer,
        LoginRiskAssessorInterface $risk,
        UserPresenterInterface $presenter,
        Repository $config,
    ): JsonResponse {
        $validated = $request->validate($this->credentialRules());
        $options = $this->ceremonies->take('login', $validated['ceremony_token']) ?? throw $this->expiredCeremony();

        try {
            $passkey = $verify($this->credential($validated['credential']), WebAuthn::fromJson($options, PublicKeyCredentialRequestOptions::class));
        } catch (InvalidPasskeyException) {
            throw ValidationException::withMessages(['credential' => __('laranail/authkit::messages.passkey_not_accepted')]);
        }

        $model = UserModelResolver::resolve();
        $user = PasskeyOwners::as($passkey, $model);

        // A passkey of another authenticatable model -- an administrator's, say -- is real, and is
        // still not a way into this API's accounts.
        if (! $user instanceof Authenticatable) {
            throw ValidationException::withMessages(['credential' => __('laranail/authkit::messages.passkey_not_accepted')]);
        }

        $passkey->setRelation('user', $user);

        if (! Passkeys::allowsLogin($request, $passkey)) {
            throw ValidationException::withMessages(['credential' => __('laranail/authkit::messages.passkey_not_accepted')]);
        }

        // The issuer refuses a locked account, as it does for every other way of signing in.
        $token = $issuer->execute(user: $user, name: 'api-passkey', twoFactorVerified: true);

        $risk->record($user, (string) $config->get('laranail.authkit.guard', 'web'), $request->ip(), $request->userAgent(), successful: true);

        return response()->json([
            'status' => 'success',
            'data'   => ['token' => $token->token, 'user' => $presenter->present($token->user)],
        ])->header('Cache-Control', 'no-store');
    }
}
