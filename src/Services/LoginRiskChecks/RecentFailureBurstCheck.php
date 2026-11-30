<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services\LoginRiskChecks;

use Illuminate\Contracts\Config\Repository;
use Simtabi\Laranail\AuthKit\Support\LoginAttempt;
use Simtabi\Laranail\AuthKit\Support\LoginHistory;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskCheckInterface;

/**
 * A sign-in that succeeds immediately after a run of failures is the shape of a guessed or
 * stuffed password. This is the one signal that says something about *how* the sign-in was
 * reached rather than where from, which is why it stands apart from lockout: lockout stops an
 * attacker mid-run, and this reports the run that did succeed.
 */
final class RecentFailureBurstCheck implements LoginRiskCheckInterface
{
    public function __construct(private Repository $config) {}

    public function score(): int
    {
        return 30;
    }

    public function evaluate(LoginAttempt $attempt, LoginHistory $history): ?string
    {
        $threshold = max(1, (int) $this->config->get('laranail.authkit.suspicious_login.failure_burst', 3));

        return $history->recentFailures >= $threshold ? 'recent_failures' : null;
    }
}
