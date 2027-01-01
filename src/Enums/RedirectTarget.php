<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/** The moments AuthKit sends somebody somewhere else. */
enum RedirectTarget: string
{
    case AfterLogin = 'after_login';

    case AfterRegistration = 'after_registration';

    case AfterLogout = 'after_logout';

    case AfterPasswordReset = 'after_password_reset';

    case AfterEmailVerification = 'after_email_verification';
}
