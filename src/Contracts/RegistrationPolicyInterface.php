<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;

/**
 * Whether a new account may be created, asked by every path that creates one.
 *
 * One answer for every path closes the gap where registration was switched off and a provider
 * sign-in still created accounts. Bind your own for an invitation list or an address allowlist;
 * the default reads `laranail.authkit.registration.*`.
 */
interface RegistrationPolicyInterface
{
    /**
     * @param string|null $email the address the account would have, when the path knows it
     */
    public function allows(RegistrationPath $path, ?string $email = null): bool;
}
