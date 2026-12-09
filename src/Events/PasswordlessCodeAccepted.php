<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/** A code was accepted for an account. Carries no code and no destination. */
final readonly class PasswordlessCodeAccepted
{
    public function __construct(
        public string $userClass,
        public string $userId,
        public string $channel,
        public bool $secondFactorRequired,
    ) {}
}
