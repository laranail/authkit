<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Simtabi\Laranail\AuthKit\Support\PasswordlessVerification;

interface VerifyPasswordlessCodeInterface
{
    /**
     * Check a sign-in code for a caller that signs in its own way, such as a browser session. The
     * caller must still ask for the second factor when `secondFactor` is true. The challenge is
     * spent on success.
     */
    public function verify(string $challengeToken, string $code): PasswordlessVerification;
}
