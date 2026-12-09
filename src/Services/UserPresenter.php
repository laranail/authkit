<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Contracts\Support\Arrayable;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;

/**
 * The model's own array, without the credentials this package stores on it.
 *
 * The model's `$hidden` is not enough to rely on. Fortify's `TwoFactorAuthenticatable` adds the
 * two-factor columns without hiding them, and an application that never listed them returned the
 * TOTP secret and the recovery codes, encrypted, to the client on every completed challenge --
 * measured 2026-12-09 against the workbench model, which hides only `password` and
 * `remember_token`. Encrypted is not harmless: a logged response plus a later `APP_KEY` leak gives
 * up the seed. So the attributes below are removed whatever the model says.
 */
final class UserPresenter implements UserPresenterInterface
{
    /** Never sent to a client, whether or not the model hides them. */
    public const array CREDENTIAL_ATTRIBUTES = [
        'password',
        'remember_token',
        'two_factor_secret',
        'two_factor_recovery_codes',
    ];

    public function present(Authenticatable $user): array
    {
        $attributes = $user instanceof Arrayable
            ? $user->toArray()
            : [$user->getAuthIdentifierName() => $user->getAuthIdentifier()];

        foreach ([...self::CREDENTIAL_ATTRIBUTES, $user->getAuthPasswordName(), $user->getRememberTokenName()] as $name) {
            unset($attributes[$name]);
        }

        return $attributes;
    }
}
