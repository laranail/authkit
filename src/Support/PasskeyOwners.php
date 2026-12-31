<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Laravel\Passkeys\Passkey;
use Illuminate\Database\Eloquent\Model;

/**
 * Which owner types in `passkeys` name the same account.
 *
 * An application may put more than one class over one row: `authkit-oauth` recommends a Passport
 * model beside the Sanctum one, over the same `users` table. A passkey stores the class that
 * registered it, so comparing classes hid it from the other one, and account deletion left it behind.
 *
 * Two classes name the same account only when both are the model of a configured auth provider and
 * they share a connection, table and key name. Anything else is compared by its own class, so the
 * same id in another table, or in a class the application never signs in, stays another owner.
 */
final class PasskeyOwners
{
    /** @return non-empty-list<string> the `passkeyable_type` values this owner's passkeys may carry */
    public static function types(Model $owner): array
    {
        $providers = self::providerModels();

        if (! in_array($owner::class, array_map(get_class(...), $providers), true)) {
            return [$owner->getMorphClass()];
        }

        $types = [$owner->getMorphClass()];

        foreach ($providers as $model) {
            if ($model->getTable() === $owner->getTable()
                && $model->getKeyName() === $owner->getKeyName()
                && $model->getConnection()->getName() === $owner->getConnection()->getName()) {
                $types[] = $model->getMorphClass();
            }
        }

        return array_values(array_unique($types));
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

    /** @return list<Model> */
    private static function providerModels(): array
    {
        $models = [];

        // @facade-call-exempt: Read by an Eloquent relation on the host's model, which the container does not build.
        foreach ((array) config('auth.providers', []) as $provider) {
            $model = $provider['model'] ?? null;

            if (is_string($model) && is_subclass_of($model, Model::class)) {
                $models[] = new $model;
            }
        }

        return $models;
    }
}
