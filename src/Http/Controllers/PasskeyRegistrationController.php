<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers;

use RuntimeException;
use Laravel\Passkeys\Passkey;
use Illuminate\Database\Eloquent\Model;
use Laravel\Passkeys\Actions\DeletePasskey;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Illuminate\Auth\AuthenticationException;
use Simtabi\Laranail\AuthKit\Support\PasskeyOwners;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Laravel\Passkeys\Contracts\PasskeyDeletedResponse;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Laravel\Passkeys\Http\Controllers\PasskeyRegistrationController as BasePasskeyRegistrationController;

/**
 * Authorizes a browser passkey deletion against its full polymorphic owner.
 *
 * `laravel/passkeys` compares only the passkey's numeric user id with the signed-in account's key.
 * Auth Kit's passkeys are polymorphic, so two owning models that share a primary-key value would
 * be indistinguishable under that check. Binding this class over the vendor controller keeps
 * Fortify's route actions intact while checking the morph type and identifier before deletion.
 */
final class PasskeyRegistrationController extends BasePasskeyRegistrationController
{
    public function __construct(
        private AuthFactory $auth,
        private ConfigRepository $config,
        private PasskeyDeletedResponse $response,
    ) {}

    public function destroy(
        Passkey $passkey,
        DeletePasskey $deletePasskey,
    ): PasskeyDeletedResponse {
        $user = $this->auth->guard((string) $this->config->get('passkeys.guard', 'web'))->user()
            ?? throw new AuthenticationException;

        if (! $user instanceof PasskeyUser) {
            throw new RuntimeException('User model must implement the PasskeyUser contract.');
        }

        abort_unless($this->owns($user, $passkey), 403);

        $deletePasskey($user, $passkey);

        return $this->response;
    }

    /** Whether the passkey belongs to this account's model type and identifier, not its id alone. */
    private function owns(PasskeyUser $user, Passkey $passkey): bool
    {
        if (! $user instanceof Model) {
            return false;
        }

        $ownerType = $passkey->getAttribute('passkeyable_type');
        $ownerId = $passkey->getAttribute('passkeyable_id');

        if (! is_string($ownerType) || $ownerId === null) {
            return false;
        }

        // Stored either as a morph-map alias or as the model's class name. Resolve an alias back to
        // its class so both forms authorize the same owner, whichever way the row was written.
        $ownerClass = Relation::getMorphedModel($ownerType) ?? $ownerType;

        return (in_array($ownerType, PasskeyOwners::types($user), true) || $ownerClass === $user::class)
            && (string) $ownerId === (string) $user->getKey();
    }
}
