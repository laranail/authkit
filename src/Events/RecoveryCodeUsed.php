<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * A recovery code was spent, at a sign-in challenge or to authorize a change.
 *
 * Spending one is how an account is recovered without its factor, so it is worth a listener's
 * attention even when it was the holder. `remaining` is how many unspent codes are left.
 */
final readonly class RecoveryCodeUsed
{
    public function __construct(
        public string $userType,
        public string $userId,
        public int $remaining,
    ) {}
}
