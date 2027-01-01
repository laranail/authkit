<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support\Hooks;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;

/** The application's closure, given the shipped answer. */
final readonly class HookedAccountStatus implements AccountStatusInterface
{
    public function __construct(private AccountStatusInterface $inner, private Closure $hook) {}

    public function canSignIn(Authenticatable $user): bool
    {
        return (bool) ($this->hook)($user, $this->inner->canSignIn($user));
    }
}
