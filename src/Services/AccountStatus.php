<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;

/**
 * The default account status: one attribute, named in `accounts.disabled_attribute`.
 *
 * With no attribute named, which is the default, every account may sign in, as before. Name a
 * column that holds a value only while the account is disabled -- a `disabled_at` timestamp, or a
 * boolean `is_disabled` -- and an account whose value is neither null nor false is refused. Bind
 * your own `AccountStatusInterface` for anything richer, such as a suspension with an end date.
 */
final readonly class AccountStatus implements AccountStatusInterface
{
    public function __construct(private Repository $config) {}

    public function canSignIn(Authenticatable $user): bool
    {
        $attribute = $this->config->get('laranail.authkit.accounts.disabled_attribute');

        if (! is_string($attribute) || $attribute === '') {
            return true;
        }

        $value = $user->{$attribute} ?? null;

        return $value === null || $value === false;
    }
}
