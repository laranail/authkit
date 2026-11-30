<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services\LoginRiskChecks;

use Simtabi\Laranail\AuthKit\Support\LoginAttempt;
use Simtabi\Laranail\AuthKit\Support\LoginHistory;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskCheckInterface;

final class NewIpCheck implements LoginRiskCheckInterface
{
    public function score(): int
    {
        return 10;
    }

    public function evaluate(LoginAttempt $attempt, LoginHistory $history): ?string
    {
        // An account with no successful sign-in behind it has no "usual" address to differ from,
        // so a first sign-in is not a new-address signal. Without this the very first login an
        // account ever makes scores on every signal at once.
        if (! $history->hasTrustedHistory || $attempt->ipHash === null) {
            return null;
        }

        return $history->ipSeen ? null : 'new_ip';
    }
}
