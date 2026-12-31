<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions\Fortify;

use SensitiveParameter;
use Laravel\Fortify\Fortify;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Laravel\Fortify\Actions\ConfirmPassword as FortifyConfirmPassword;

/**
 * Fortify's browser password confirmation, checking the normalised form of a password first when
 * `passwords.normalize_unicode` is on. Bound in place of Fortify's class; with the option off, or
 * with an application's own `Fortify::confirmPasswordsUsing()` callback, Fortify's runs unchanged.
 */
final class ConfirmPassword extends FortifyConfirmPassword
{
    public function __construct(private PasswordNormalizerInterface $passwords) {}

    /**
     * @param mixed $user
     *
     * @return bool
     */
    public function __invoke(StatefulGuard $guard, $user, #[SensitiveParameter] ?string $password = null)
    {
        if (Fortify::$confirmPasswordsUsingCallback !== null || $password === null
            || ! $user instanceof Authenticatable || ! $this->passwords->enabled()) {
            return parent::__invoke($guard, $user, $password);
        }

        return parent::__invoke($guard, $user, $this->passwords->matchingForm($password, $user->getAuthPassword()) ?? $password);
    }
}
