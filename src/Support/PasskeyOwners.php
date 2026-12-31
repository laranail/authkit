<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Laravel\Passkeys\Passkey;
use Illuminate\Database\Eloquent\Model;

/**
 * Which owner types in `passkeys` name the same account ({@see SharedAccounts}).
 *
 * A passkey stores the class that registered it, so comparing classes hid it from the account's
 * other class, and account deletion left it behind.
 */
final class PasskeyOwners
{
    /** @return non-empty-list<string> the `passkeyable_type` values this owner's passkeys may carry */
    public static function types(Model $owner): array
    {
        $others = array_map(
            static fn (Model $model): string => $model->getMorphClass(),
            SharedAccounts::classes($owner),
        );

        return array_values(array_unique([$owner->getMorphClass(), ...$others]));
    }

    /**
     * The passkey's owner as the given class: itself when it already is one, the same row read
     * through that class when the two name one account, and null when it is someone else's.
     *
     * @param string $model an Eloquent model class
     */
    public static function as(Passkey $passkey, string $model): ?Model
    {
        $owner = $passkey->getAttribute('user');

        if ($owner instanceof Model && $owner instanceof $model) {
            return $owner;
        }

        if (! is_subclass_of($model, Model::class)) {
            return null;
        }

        $target = new $model;
        $types = self::types($target);

        // A class that shares its row with no other keeps the class check above as its whole answer.
        if (count($types) === 1 || ! in_array($passkey->getAttribute('passkeyable_type'), $types, true)) {
            return null;
        }

        // Through the class's own scopes: a row it cannot sign in stays refused.
        return $target->newQuery()->whereKey($passkey->getAttribute('passkeyable_id'))->first();
    }
}
