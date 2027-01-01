<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/** An account set or replaced its security answers. Carries neither questions nor answers. */
final readonly class SecurityAnswersUpdated
{
    public function __construct(
        public string $userType,
        public string $userId,
    ) {}
}
