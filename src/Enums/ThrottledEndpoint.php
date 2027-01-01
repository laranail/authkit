<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/** The endpoints with a limiter of their own: the keys of `laranail.authkit.throttles`. */
enum ThrottledEndpoint: string
{
    case Register = 'register';

    case Login = 'login';

    case PasswordEmail = 'password_email';

    case PasswordReset = 'password_reset';

    case VerificationSend = 'verification_send';

    case VerificationVerify = 'verification_verify';

    case TwoFactorManagement = 'two_factor_management';

    case AccountDeletion = 'account_deletion';

    case EmailChange = 'email_change';

    case PasswordConfirmation = 'password_confirmation';

    case TokenManagement = 'token_management';

    case SessionManagement = 'session_management';

    case PasskeyLogin = 'passkey_login';

    case PasskeyManagement = 'passkey_management';

    case SessionLock = 'session_lock';

    /** The name its limiter is registered under. */
    public function limiter(): string
    {
        return 'laranail-authkit-' . str_replace('_', '-', $this->value);
    }
}
