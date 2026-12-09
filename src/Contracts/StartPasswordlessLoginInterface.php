<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Simtabi\Laranail\AuthKit\Support\PasswordlessChallenge;

/**
 * Begins sign-in by one-time code.
 *
 * Bound so an application can replace the whole step -- its own channel choice, its own limits --
 * without reimplementing the controller. What it must not change is the one guarantee the default
 * exists to hold: the answer is the same whether or not the identifier is registered.
 */
interface StartPasswordlessLoginInterface
{
    public function execute(string $identifier, string $channel): PasswordlessChallenge;
}
