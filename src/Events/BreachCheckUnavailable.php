<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * Have I Been Pwned did not answer, so a password was accepted without the breach check.
 *
 * Carries nothing about the password or the account. `$status` is the HTTP status, or 0 when no
 * response arrived at all.
 */
final readonly class BreachCheckUnavailable
{
    public function __construct(public int $status) {}
}
