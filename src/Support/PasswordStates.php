<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Container\Container;
use Simtabi\Laranail\Password\Domain\Contracts\StateRepository;

/**
 * Where laranail/password keeps the per-account password facts, when it is installed.
 *
 * That package is suggested, not required, so its classes are only named here: `bound()` answers
 * false until the package's provider has registered the repository, and naming a class that is not
 * installed is not an error until something tries to load it.
 *
 * The state repository is its own binding. It used to be a *capability* of the history store,
 * discovered with `instanceof`, because the package this replaces added state to an interface that
 * had already shipped. Asking the history repository whether it is also a state repository now
 * answers false forever -- they are separate bindings -- so a rename that kept the `instanceof`
 * would make every state read return null while reporting the package as absent.
 */
final class PasswordStates
{
    public static function store(Container $container): ?StateRepository
    {
        return $container->bound(StateRepository::class)
            ? $container->make(StateRepository::class)
            : null;
    }
}
