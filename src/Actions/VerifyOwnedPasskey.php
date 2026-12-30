<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Laravel\Passkeys\Passkey;
use Illuminate\Database\Eloquent\Model;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Simtabi\Laranail\AuthKit\Models\Passkey as OwnedPasskey;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;

/**
 * Checks a passkey's owner by model type as well as id.
 *
 * The vendor action compares `user_id` alone, so another model's passkey with the same id confirmed
 * a password, and on the browser sign-in route signed that id into the wrong guard.
 */
class VerifyOwnedPasskey extends VerifyPasskey
{
    /** @param class-string<Model>|null $ownerModel the model a sign-in's owner must be */
    public function __construct(private readonly ?string $ownerModel = null) {}

    public function ensurePasskeyBelongsToUser(Passkey $passkey, ?PasskeyUser $user): void
    {
        parent::ensurePasskeyBelongsToUser($passkey, $user);

        // An application's own passkey model has no owner type to compare.
        if (! $passkey instanceof OwnedPasskey) {
            return;
        }

        $foreign = $user instanceof Model
            ? $passkey->getAttribute('passkeyable_type') !== $user->getMorphClass()
            : $this->ownerModel !== null && ! $passkey->user instanceof $this->ownerModel;

        if ($foreign) {
            throw InvalidPasskeyException::make(__('Passkey not recognized. It may have been removed from your account.'));
        }
    }
}
