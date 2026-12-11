<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

enum AuthStatus: string
{
    case Passed = 'passed';
    case Failed = 'failed';
    case Throttled = 'throttled';
    case Locked = 'locked';

    /**
     * The password was right and the account's address is still unproven, with
     * `login.require_verified_email` on.
     *
     * Not `Failed`: nothing is wrong with the credentials, and a client told only that they failed
     * would show "invalid credentials" to someone who needs to read their email instead. Not
     * `Passed` either, which is the whole point of the setting.
     */
    case Unconfirmed = 'unconfirmed';
}
