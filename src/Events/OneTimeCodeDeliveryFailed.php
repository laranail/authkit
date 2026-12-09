<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * Immutable audit metadata; never contains credentials or model instances.
 *
 * `reason` is a classified value from `Enums\OneTimeCodeDeliveryFailure`, never a transport's own
 * error text, which can quote the address or number it failed to reach.
 */
final readonly class OneTimeCodeDeliveryFailed
{
    public function __construct(
        public string $userType,
        public string $userId,
        public string $purpose,
        public string $method,
        public string $reason,
    ) {}
}
