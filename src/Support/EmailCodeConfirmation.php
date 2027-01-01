<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;

/**
 * Whether an account may prove itself with an emailed code in place of its password.
 *
 * Only a passwordless account may: one with no password hash, or one recorded as never having chosen
 * its password, as a provider-created account is. Otherwise a session plus the mailbox would stand in
 * for the password, and for the second factor the account enrolled. An unknown origin is not
 * passwordless. `password_confirmation.restrict_email_code` set to `false` allows every account.
 */
final readonly class EmailCodeConfirmation
{
    public function __construct(
        private Repository $config,
        private ChosenPasswordsInterface $chosenPasswords,
    ) {}

    public function allowedFor(Authenticatable $user): bool
    {
        return ! (bool) $this->config->get('laranail.authkit.password_confirmation.restrict_email_code', true)
            || (string) $user->getAuthPassword() === ''
            || $this->chosenPasswords->chosen($user) === false;
    }
}
