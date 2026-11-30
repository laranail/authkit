<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Simtabi\Laranail\AuthKit\Support\LoginAttempt;
use Simtabi\Laranail\AuthKit\Support\LoginHistory;

interface LoginRiskCheckInterface
{
    /** Points this signal contributes when it fires. */
    public function score(): int;

    /**
     * A reason key when the signal fires for this sign-in, or null when it does not.
     *
     * The key is resolved against `laranail/authkit::messages.login_risk_reason_<key>` for
     * display, and is stored verbatim on the attempt, so it stays readable in an audit trail.
     */
    public function evaluate(LoginAttempt $attempt, LoginHistory $history): ?string;
}
