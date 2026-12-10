<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\AccountClaimProof;

/**
 * Hands an account whose address was never proven to the person who has just proved it.
 *
 * Bound to `Actions\ClaimAccount`. Called at every first proof of the mailbox: a password reset,
 * a sign-in by emailed code, and a provider sign-in matched by email in authkit-social-login.
 */
interface ClaimAccountInterface
{
    /**
     * Remove every way into the account that its registrant could have added, and mark the
     * address verified. Does nothing to an account whose address is already proven, or whose model
     * does not implement `MustVerifyEmail`.
     */
    public function execute(Model&Authenticatable $user, AccountClaimProof $proof): void;
}
