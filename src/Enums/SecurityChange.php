<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/**
 * A change to how an account signs in, or a recovery of it, that its holder is told about.
 *
 * NIST SP 800-63B-4 asks for a notice when an authenticator is bound or removed and when an
 * account is recovered, so the holder of a hijacked account learns of it from the change itself.
 * The value names the translation line the notice reads.
 */
enum SecurityChange: string
{
    case PASSWORD_CHANGED = 'password_changed';
    case PASSWORD_RESET = 'password_reset';
    case EMAIL_CHANGED = 'email_changed';
    case TWO_FACTOR_ENABLED = 'two_factor_enabled';
    case TWO_FACTOR_DISABLED = 'two_factor_disabled';
    case RECOVERY_CODES_REGENERATED = 'recovery_codes_regenerated';
    case RECOVERY_CODE_USED = 'recovery_code_used';
    case PASSKEY_ADDED = 'passkey_added';
    case PASSKEY_REMOVED = 'passkey_removed';

    /** Another account (a social or identity provider) can now sign in to this one. Sent by authkit-social-login. */
    case IDENTITY_LINKED = 'identity_linked';

    /** An identity provider can no longer sign in to this account. Sent by authkit-social-login. */
    case IDENTITY_UNLINKED = 'identity_unlinked';
}
