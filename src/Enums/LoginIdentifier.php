<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/** The shipped user columns a sign-in identifier can be looked up against. */
enum LoginIdentifier: string
{
    case Email = 'email';

    case Username = 'username';
}
