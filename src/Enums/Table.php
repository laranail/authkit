<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/** The tables AuthKit reads and writes; the value is the config section that names each. */
enum Table: string
{
    case Lockouts = 'lockout';

    case OneTimeCodes = 'one_time_codes';

    case Sessions = 'sessions';

    case LoginAttempts = 'suspicious_login';

    case UsernameHistory = 'usernames';

    /** The accounts table the two-factor columns are added to; it uses the model's connection. */
    case TwoFactor = 'two_factor';
}
