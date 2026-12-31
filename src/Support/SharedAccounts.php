<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Database\Eloquent\Model;

/**
 * The other classes that name the same account.
 *
 * An application may put more than one class over one row: `authkit-oauth` recommends a Passport
 * model beside the Sanctum one, over the same `users` table. What one class knows about the account
 * -- its passkeys, its Sanctum tokens, that its address must be proven -- holds for the row.
 *
 * Two classes name the same account only when both are the model of a configured auth provider and
 * they share a connection, table and key name. The same id in another table, or in a class the
 * application never signs in, is another owner.
 */
final class SharedAccounts
{
    /** @return list<Model> an empty instance of each other class naming this owner's table */
    public static function classes(Model $owner): array
    {
        $providers = self::providerModels();

        if (! isset($providers[$owner::class])) {
            return [];
        }

        unset($providers[$owner::class]);

        return array_values(array_filter(
            $providers,
            static fn (Model $model): bool => $model->getTable() === $owner->getTable()
                && $model->getKeyName() === $owner->getKeyName()
                && $model->getConnection()->getName() === $owner->getConnection()->getName(),
        ));
    }

    /**
     * This account read as each of its other classes, from the attributes already loaded.
     *
     * @return list<Model>
     */
    public static function of(Model $owner): array
    {
        return array_map(
            static fn (Model $model): Model => $model->newFromBuilder($owner->getAttributes(), $owner->getConnectionName()),
            self::classes($owner),
        );
    }

    /** @return array<class-string<Model>, Model> */
    private static function providerModels(): array
    {
        $models = [];

        // @facade-call-exempt: Read on behalf of host models, which the container does not build.
        foreach ((array) config('auth.providers', []) as $provider) {
            $model = $provider['model'] ?? null;

            if (is_string($model) && is_subclass_of($model, Model::class)) {
                $models[$model] = new $model;
            }
        }

        return $models;
    }
}
