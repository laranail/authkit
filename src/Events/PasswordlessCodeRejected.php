<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * A sign-in by code was refused.
 *
 * **It carries no identifier, and that is the point.** `reason` distinguishes an expired challenge
 * from a wrong code, which is what an operator needs. Adding the submitted address would rebuild
 * the enumeration oracle the uniform response exists to close -- in the application's own audit
 * log, where it would look like diligence. `AuthenticationFailed` already states this rule for the
 * password path; this follows it.
 *
 * `unknown_identifier` is deliberately absent from the reasons. An unregistered identifier is
 * refused at verification like any other wrong code, and nothing is dispatched at `start`, so no
 * listener can be used to count which identifiers exist.
 */
final readonly class PasswordlessCodeRejected
{
    public function __construct(
        public string $reason,
    ) {}
}
