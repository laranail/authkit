<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * Immutable audit metadata; never contains credentials or model instances.
 *
 * The destination is the masked hint, never the address or number: an event an application writes
 * to a log is the last place to start retaining contact data the code table itself does not hold.
 */
final readonly class OneTimeCodeSent
{
    public function __construct(
        public string $userType,
        public string $userId,
        public string $purpose,
        public string $method,
        public string $channel,
        public string $destinationHint,
    ) {}
}
