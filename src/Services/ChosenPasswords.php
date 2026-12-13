<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\PasswordStates;
use Simtabi\Laranail\PasswordHistory\Support\PasswordOrigin;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;

/**
 * Whether the holder chose the account's password, kept in laranail/password-history's per-account
 * state row (`$user->passwordState()`).
 *
 * That package is suggested, not required. Without it nothing stores the fact: `record()` and
 * `forget()` do nothing and `chosen()` answers null, which callers treat as they did before the fact
 * was kept. The two columns an earlier release could add to the users table are no longer read or
 * written (docs/upgrading.md says how to move what they held).
 */
final class ChosenPasswords implements ChosenPasswordsInterface
{
    public function __construct(private Container $container) {}

    public function record(Authenticatable $user): void
    {
        PasswordStates::store($this->container)?->passwordChanged($user, null, PasswordOrigin::Chosen);
    }

    public function forget(Authenticatable $user): void
    {
        PasswordStates::store($this->container)?->passwordChanged($user, null, PasswordOrigin::Generated);
    }

    public function chosen(Authenticatable $user): ?bool
    {
        $origin = PasswordStates::store($this->container)?->snapshot($user)->origin;

        return $origin instanceof PasswordOrigin ? $origin === PasswordOrigin::Chosen : null;
    }
}
