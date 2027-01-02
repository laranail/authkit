<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use RuntimeException;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Laravel\Passkeys\Passkey;
use Illuminate\Http\JsonResponse;
use Laravel\Passkeys\Support\WebAuthn;
use Illuminate\Database\Eloquent\Model;
use Laravel\Passkeys\Actions\StorePasskey;
use Illuminate\Contracts\Config\Repository;
use Laravel\Passkeys\Actions\DeletePasskey;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Webauthn\PublicKeyCredentialCreationOptions;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Laravel\Passkeys\Actions\GenerateRegistrationOptions;
use Simtabi\Laranail\AuthKit\Contracts\PasskeyCeremoniesInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;
use Simtabi\Laranail\AuthKit\Http\Controllers\Api\Concerns\ReadsPasskeyCredentials;

/** The signed-in account's passkeys: list, register, rename and remove them over a token. */
final class PasskeyController
{
    use ReadsPasskeyCredentials;
    use ResolvesAuthenticatedUser;

    public function __construct(
        private PasskeyCeremoniesInterface $ceremonies,
        private AccountKey $accounts,
        private Repository $config,
    ) {}

    public function index(Request $request): JsonResponse
    {
        $passkeys = $this->passkeyUser($request)->passkeys()->latest()->get()
            ->map(fn (Passkey $passkey): array => $this->present($passkey))->values()->all();

        return response()->json(['status' => 'success', 'data' => ['passkeys' => $passkeys]])
            ->header('Cache-Control', 'no-store');
    }

    public function options(Request $request, GenerateRegistrationOptions $generate): JsonResponse
    {
        $user = $this->passkeyUser($request);

        // Here as well as on the model, so a client is refused before the ceremony, not after it.
        EmailVerification::assertVerified($user);

        $options = $generate($user);

        return response()->json([
            'status' => 'success',
            'data'   => ['options' => WebAuthn::toBrowserArray($options)]
                + $this->ceremonies->begin('register', WebAuthn::toJson($options), $this->owner($user)),
        ])->header('Cache-Control', 'no-store');
    }

    public function store(Request $request, StorePasskey $store): JsonResponse
    {
        $validated = $request->validate(['name' => ['required', 'string', 'max:255'], ...$this->credentialRules()]);
        $user = $this->passkeyUser($request);

        $options = $this->ceremonies->take('register', $validated['ceremony_token'], $this->owner($user)) ?? throw $this->expiredCeremony();

        try {
            $passkey = $store($user, $validated['name'], $this->credential($validated['credential']), WebAuthn::fromJson($options, PublicKeyCredentialCreationOptions::class));
        } catch (InvalidPasskeyException) {
            throw ValidationException::withMessages(['credential' => __('laranail/authkit::messages.passkey_not_accepted')]);
        }

        return response()->json(['status' => 'success', 'data' => ['passkey' => $this->present($passkey)]], 201);
    }

    public function update(Request $request, string $passkey): JsonResponse
    {
        $validated = $request->validate(['name' => ['required', 'string', 'max:255']]);
        $owned = $this->ownPasskey($request, $passkey);

        $owned->forceFill(['name' => $validated['name']])->save();

        return response()->json(['status' => 'success', 'data' => ['passkey' => $this->present($owned)]]);
    }

    public function destroy(Request $request, string $passkey, DeletePasskey $delete): Response
    {
        $delete($this->passkeyUser($request), $this->ownPasskey($request, $passkey));

        return response()->noContent();
    }

    /** @return array<string, mixed> */
    private function present(Passkey $passkey): array
    {
        return [
            'id'            => $passkey->getKey(),
            'name'          => $passkey->getAttribute('name'),
            'authenticator' => $passkey->getAttribute('authenticator'),
            'last_used_at'  => $passkey->getAttribute('last_used_at')?->toIso8601String(),
            'created_at'    => $passkey->getAttribute('created_at')?->toIso8601String(),
        ];
    }

    /** One of this account's own passkeys; another account's id answers 404, as a missing one does. */
    private function ownPasskey(Request $request, string $id): Passkey
    {
        $passkey = $this->passkeyUser($request)->passkeys()->whereKey($id)->first();

        abort_unless($passkey instanceof Passkey, 404);

        return $passkey;
    }

    private function passkeyUser(Request $request): PasskeyUser&Authenticatable&Model
    {
        $user = $this->authenticatedUserModel($request);

        if (! $user instanceof PasskeyUser) {
            throw new RuntimeException(sprintf(
                'laranail/authkit\'s passkey routes need [%s] to implement Laravel\Fortify\Contracts\PasskeyUser and use '
                . 'Simtabi\Laranail\AuthKit\PasskeyAuthenticatable; see docs/passkeys.md.',
                $user::class,
            ));
        }

        return $user;
    }

    private function owner(Authenticatable $user): string
    {
        return $this->accounts->for($user, (string) $this->config->get('laranail.authkit.guard', 'web'));
    }
}
