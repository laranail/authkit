<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Contracts\Config\Repository;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;

/**
 * The default registration policy: two switches, read on every call.
 *
 * `registration.enabled` answers for the password path. `registration.providers` answers for a
 * provider sign-up and follows `enabled` while it is null, so one switch closes both and two
 * express "provider sign-up only". The browser form also needs Fortify's `registration` feature
 * to be mounted at all; this policy decides whether a submission may create the account.
 */
final readonly class RegistrationPolicy implements RegistrationPolicyInterface
{
    public function __construct(private Repository $config) {}

    public function allows(RegistrationPath $path, ?string $email = null): bool
    {
        $enabled = (bool) $this->config->get('laranail.authkit.registration.enabled', true);

        return match ($path) {
            RegistrationPath::Password => $enabled,
            RegistrationPath::Provider => (bool) ($this->config->get('laranail.authkit.registration.providers') ?? $enabled),
        };
    }
}
