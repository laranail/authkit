<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/** The feature switches of `laranail.authkit.fortify.features`. */
enum Feature: string
{
    case Registration = 'registration';

    case ResetPasswords = 'reset-passwords';

    case EmailVerification = 'email-verification';

    case UpdateProfileInformation = 'update-profile-information';

    case UpdatePasswords = 'update-passwords';

    case TwoFactorAuthentication = 'two-factor-authentication';

    case Passkeys = 'passkeys';

    case DeleteAccount = 'delete-account';

    case SocialLogin = 'social-login';
}
