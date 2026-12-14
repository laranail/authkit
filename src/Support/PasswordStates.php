<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Container\Container;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordStateStore;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordHistoryStore;

/**
 * Where laranail/password-history keeps the per-account password facts, when it is installed.
 *
 * That package is suggested, not required, so its classes are only named here: `instanceof` against a
 * class that does not exist is false rather than an error, and `bound()` answers false until the
 * package's provider has registered a store. A store an application wrote against the package's
 * first release has no state methods and answers null too, which is the same as not installed.
 */
final class PasswordStates
{
    public static function store(Container $container): ?PasswordStateStore
    {
        if (! $container->bound(PasswordHistoryStore::class)) {
            return null;
        }

        $store = $container->make(PasswordHistoryStore::class);

        return $store instanceof PasswordStateStore ? $store : null;
    }
}
