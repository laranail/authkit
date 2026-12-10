<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Whether an account's password is one its holder chose.
 *
 * An account a provider created holds a random password nobody knows; the password column cannot
 * tell it from a chosen one. authkit-social-login asks this before unlinking an account's last
 * provider. Kept in `password_set_at`, which an application adds by publishing the password-change
 * migrations.
 */
interface ChosenPasswordsInterface
{
    /** The holder has just chosen a password: at registration, a reset or a change. */
    public function record(Authenticatable $user): void;

    /** The password was replaced by one nobody knows, as claiming an account does. */
    public function forget(Authenticatable $user): void;

    /**
     * True or false once `password_set_at` exists; null while the application has not added it, so
     * a caller can keep the behaviour it had before rather than guess.
     */
    public function chosen(Authenticatable $user): ?bool;
}
