<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Whether an account's password is one its holder chose.
 *
 * An account a provider created holds a random password nobody knows; the password column cannot
 * tell it from a chosen one. authkit-social-login asks this before unlinking an account's last
 * provider. Kept in laranail/password-history's per-account state row.
 */
interface ChosenPasswordsInterface
{
    /** The holder has just chosen a password: at registration, a reset or a change. */
    public function record(Authenticatable $user): void;

    /** The password was replaced by one nobody knows, as claiming an account does. */
    public function forget(Authenticatable $user): void;

    /**
     * True or false once the state row records an origin; null while nothing does (the package is
     * absent, or the account's password was never recorded), so a caller can keep the behaviour it
     * had before rather than guess.
     */
    public function chosen(Authenticatable $user): ?bool;
}
