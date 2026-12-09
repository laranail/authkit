<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/** A signed-in token or browser session was locked, without signing it out. */
final readonly class SessionLocked
{
    /** @param string $reason `idle` (no use for `sessions.idle_lock_minutes`) or `request` (the client asked) */
    public function __construct(
        public string $userType,
        public string $userId,
        public string $reason,
    ) {}
}
