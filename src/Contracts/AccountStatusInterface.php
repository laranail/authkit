<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Whether an account may sign in and keep using what it signed in with.
 *
 * Asked where a credential is minted -- `IssueTokenForUserInterface`, `LoginUserInterface` and
 * Fortify's sign-in step when those browser routes are mounted -- so no first factor can route
 * around it, and by the `laranail-authkit-active` middleware for tokens and sessions issued before
 * the account was disabled. Refusing is reversible: nothing is revoked, so enabling the account
 * again restores them.
 */
interface AccountStatusInterface
{
    public function canSignIn(Authenticatable $user): bool;
}
