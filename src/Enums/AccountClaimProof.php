<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/**
 * How the owner of an unverified account's address proved they hold the mailbox.
 *
 * Each is the first message the address's owner can answer and the registrant, if they are
 * someone else, cannot: a reset link, an emailed sign-in code, or an identity provider asserting
 * it verified the address.
 */
enum AccountClaimProof: string
{
    case PasswordReset = 'password_reset';
    case OneTimeCode = 'one_time_code';
    case IdentityProvider = 'identity_provider';
}
