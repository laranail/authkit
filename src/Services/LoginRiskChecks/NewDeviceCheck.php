<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services\LoginRiskChecks;

use Simtabi\Laranail\AuthKit\Support\LoginAttempt;
use Simtabi\Laranail\AuthKit\Support\LoginHistory;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskCheckInterface;

final class NewDeviceCheck implements LoginRiskCheckInterface
{
    /**
     * Scored above a new address, because an address changes for mundane reasons — a mobile
     * network, a train, a VPN — while the client string usually does not.
     */
    public function score(): int
    {
        return 25;
    }

    public function evaluate(LoginAttempt $attempt, LoginHistory $history): ?string
    {
        if (! $history->hasTrustedHistory || $attempt->deviceHash === null) {
            return null;
        }

        return $history->deviceSeen ? null : 'new_device';
    }
}
