<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/**
 * What a one-time code was issued for.
 *
 * The purpose is part of the identifier a code is stored under, so a code minted for one step is
 * not a code for another: an enrolment code cannot be replayed to complete a login, and a login
 * code cannot authorize disabling the factor it just satisfied. Without it every step would share
 * one namespace per account, and the weakest step would set the strength of all of them.
 */
enum OneTimeCodePurpose: string
{
    /** Proving a channel works, before the factor is active. */
    case TwoFactorEnrolment = '2fa-enrolment';

    /** Satisfying the factor at a login challenge. */
    case TwoFactorChallenge = '2fa-challenge';

    /** Authorizing a privileged change: disabling the factor, rotating recovery codes. */
    case TwoFactorStepUp = '2fa-stepup';

    /** Signing in with a code instead of a password. */
    case Passwordless = 'passwordless';

    /**
     * Confirming it is still the account's holder before a sensitive change, instead of typing a
     * password: the way an account with no password -- one made by a provider sign-in -- confirms.
     */
    case PasswordConfirmation = 'password-confirmation';

    /**
     * Proving the signed-in account receives mail at its address, as the verification link does,
     * for a person reading the mail on another device or behind a scanner that spends links.
     */
    case EmailVerification = 'email-verification';
}
