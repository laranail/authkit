<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Database\Eloquent\Model;

/**
 * Whether another account already holds an address an email change asks for.
 *
 * The shipped answer looks at every row of the user's table, ignoring global scopes. Replace it
 * where addresses are unique within a narrower set, such as one tenant of a shared database, and
 * where the database's own unique index is just as narrow.
 */
interface EmailAvailabilityInterface
{
    /** @param string $email lowercased and trimmed */
    public function taken(Model $user, string $email): bool;
}
