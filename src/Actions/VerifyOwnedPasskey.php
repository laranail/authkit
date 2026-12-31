<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Laravel\Passkeys\Passkey;
use Illuminate\Database\Eloquent\Model;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Simtabi\Laranail\AuthKit\Support\PasskeyOwners;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Simtabi\Laranail\AuthKit\Models\Passkey as OwnedPasskey;

/**
 * Checks a passkey's owner by model type as well as id; see {@see PasskeyOwners} for one row
 * under two classes.
 *
 * The vendor action compares `user_id` alone, so another model's passkey with the same id confirmed
 * a password, and on the browser sign-in route signed that id into the wrong guard.
 */
class VerifyOwnedPasskey extends VerifyPasskey
{
    /** @param ?string $ownerModel the class a sign-in's owner must be an instance of */
    public function __construct(private readonly ?string $ownerModel = null) {}

    public function ensurePasskeyBelongsToUser(Passkey $passkey, ?PasskeyUser $user): void
    {
        parent::ensurePasskeyBelongsToUser($passkey, $user);

        // An application's own passkey model has no owner type to compare.
        if (! $passkey instanceof OwnedPasskey) {
            return;
        }

        if ($user instanceof Model) {
            $owner = in_array($passkey->getAttribute('passkeyable_type'), PasskeyOwners::types($user), true) ? $user : null;
        } elseif ($this->ownerModel !== null) {
            $owner = PasskeyOwners::as($passkey, $this->ownerModel);
        } else {
            return;
        }

        if ($owner === null) {
            throw InvalidPasskeyException::make(__('Passkey not recognized. It may have been removed from your account.'));
        }

        // Everything after this check signs in or reports the owner as the class asked for.
        $passkey->setRelation('user', $owner);
    }
}
