<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/** A locked token or browser session was unlocked with the account's password. */
final readonly class SessionUnlocked
{
    public function __construct(
        public string $userType,
        public string $userId,
    ) {}
}
