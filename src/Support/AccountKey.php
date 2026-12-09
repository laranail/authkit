<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * One answer to "which account is this", shared by every feature that must agree on it.
 *
 * It was `AccountLockout::keyFor()`, which `LoginRiskAssessor` already reached through the lockout
 * service to avoid reimplementing it. A third and fourth caller are coming -- a code is bound to an
 * account, and account state is cleared on deletion -- and routing those through the lockout service
 * would make a feature that can be switched off the owner of a definition that cannot.
 *
 * `AccountLockout::keyFor()` is retained and forwards here, so no caller changed.
 *
 * Stable across addresses, identifier aliases, and Eloquent guards over the same physical account:
 * an Eloquent user is keyed by connection, table, key name and key, so two models over one row agree
 * and the same id in two tables does not; anything else is keyed by its guard's provider and class.
 */
final class AccountKey
{
    public function __construct(private Repository $config) {}

    public function for(Authenticatable $user, string $guard): string
    {
        $identity = $user instanceof Model
            ? ['model', $user->getConnection()->getName(), $user->getTable(), $user->getKeyName()]
            : ['provider', $this->config->get('auth.guards.' . $guard . '.provider', $guard), $user::class];

        return hash('sha256', json_encode([...$identity, (string) ($user instanceof Model ? $user->getKey() : $user->getAuthIdentifier())], JSON_THROW_ON_ERROR));
    }
}
