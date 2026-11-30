<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

/**
 * One sign-in, reduced to what risk assessment needs.
 *
 * The address and the client string are already digested by the time an attempt exists: this
 * object never carries a raw IP address, a user-agent string or a credential, so neither does
 * anything a check, an event or the attempts table receives.
 */
final readonly class LoginAttempt
{
    public function __construct(
        public string $accountKey,
        public string $guard,
        public ?string $ipHash,
        public ?string $deviceHash,
        public int $occurredAt,
    ) {}
}
