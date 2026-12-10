<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * An account was flagged to change its password. `reason` is `breached` when a password that
 * signed in was found in Have I Been Pwned, or the text given to the Artisan command.
 */
final readonly class PasswordChangeRequired
{
    public function __construct(
        public string $userType,
        public string $userId,
        public string $reason,
    ) {}
}
