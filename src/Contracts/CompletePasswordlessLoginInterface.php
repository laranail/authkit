<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Simtabi\Laranail\AuthKit\Support\PasswordlessOutcome;

/** Exchanges a challenge token and a code for a bearer token, or for a second-factor challenge. */
interface CompletePasswordlessLoginInterface
{
    public function execute(string $challengeToken, string $code, ?string $ip, ?string $userAgent): PasswordlessOutcome;
}
