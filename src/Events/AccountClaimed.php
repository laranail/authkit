<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * An unverified account was claimed by the owner of its address.
 *
 * Dispatched synchronously inside the claim's database transaction, after authkit has removed
 * what it owns and while the account row is locked. A package or application that stores another
 * way into an account -- a linked identity, an OAuth grant -- removes it in a listener, and a
 * listener that throws rolls the whole claim back, so the sign-in that triggered it fails closed.
 *
 * `proof` is an `Enums\AccountClaimProof` value: `password_reset`, `one_time_code` or
 * `identity_provider`.
 */
final readonly class AccountClaimed
{
    public function __construct(
        public string $userType,
        public string $userId,
        public string $proof,
    ) {}
}
