<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support\Hooks;

use Closure;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;

/** The application's closure, given the shipped policy's answer. */
final readonly class HookedRegistrationPolicy implements RegistrationPolicyInterface
{
    public function __construct(private RegistrationPolicyInterface $inner, private Closure $hook) {}

    public function allows(RegistrationPath $path, ?string $email = null): bool
    {
        return (bool) ($this->hook)($path, $email, $this->inner->allows($path, $email));
    }
}
