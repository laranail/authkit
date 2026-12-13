<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\PasswordStates;
use Simtabi\Laranail\PasswordHistory\Support\PasswordOrigin;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;

/**
 * Whether the holder chose the account's password, kept in laranail/password-history's per-account
 * state row (`$user->passwordState()`) when that package is installed.
 *
 * Without it, the deprecated `password_set_at` column on the user model's table answers instead,
 * read and written only when the column exists, as it was before the state row existed. An account
 * whose state row records no origin yet falls back to that column too, so an application that already
 * ran the publish-only migration keeps what it recorded until it moves it across (docs/upgrading.md).
 */
final class ChosenPasswords implements ChosenPasswordsInterface
{
    /** @deprecated since 0.4.0 with the migration that adds it; removable no earlier than 0.5.0. */
    public const string COLUMN = 'password_set_at';

    public function __construct(private Container $container) {}

    public function record(Authenticatable $user): void
    {
        $states = PasswordStates::store($this->container);

        if ($states !== null) {
            $states->passwordChanged($user, null, PasswordOrigin::Chosen);

            return;
        }

        if ($user instanceof Model && $this->hasColumn($user)) {
            $user->forceFill([self::COLUMN => $user->fromDateTime($user->freshTimestamp())])->save();
        }
    }

    public function forget(Authenticatable $user): void
    {
        $states = PasswordStates::store($this->container);

        if ($states !== null) {
            $states->passwordChanged($user, null, PasswordOrigin::Generated);
        }

        // Also when the state row took it: an account that still holds the deprecated column's value
        // would otherwise read as chosen again the day the row is lost.
        if ($user instanceof Model && $this->hasColumn($user) && isset($user->{self::COLUMN})) {
            $user->forceFill([self::COLUMN => null])->save();
        }
    }

    public function chosen(Authenticatable $user): ?bool
    {
        $origin = PasswordStates::store($this->container)?->snapshot($user)->origin;

        if ($origin instanceof PasswordOrigin) {
            return $origin === PasswordOrigin::Chosen;
        }

        if (! $user instanceof Model || ! $this->hasColumn($user)) {
            return null;
        }

        // `isset`, not a property read: a model that prevents access to missing attributes throws.
        return isset($user->{self::COLUMN});
    }

    private function hasColumn(Model $user): bool
    {
        return $user->getConnection()->getSchemaBuilder()->hasColumn($user->getTable(), self::COLUMN);
    }
}
