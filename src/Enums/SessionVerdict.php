<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/** What a signed-in token or browser session may do with the request it just made. */
enum SessionVerdict: string
{
    case Active = 'active';

    /** Signed in, but locked: only unlock, logout and reading the account answer. */
    case Locked = 'locked';

    /** Past its absolute lifetime: the credential has been ended and the client signs in again. */
    case Expired = 'expired';
}
