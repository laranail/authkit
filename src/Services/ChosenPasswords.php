<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;

/**
 * `password_set_at` on the user model's table, read and written only when the column exists.
 */
final class ChosenPasswords implements ChosenPasswordsInterface
{
    public const string COLUMN = 'password_set_at';

    public function record(Authenticatable $user): void
    {
        if ($user instanceof Model && $this->hasColumn($user)) {
            $user->forceFill([self::COLUMN => $user->fromDateTime($user->freshTimestamp())])->save();
        }
    }

    public function forget(Authenticatable $user): void
    {
        if ($user instanceof Model && $this->hasColumn($user) && isset($user->{self::COLUMN})) {
            $user->forceFill([self::COLUMN => null])->save();
        }
    }

    public function chosen(Authenticatable $user): ?bool
    {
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
