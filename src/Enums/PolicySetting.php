<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/**
 * The policy values an administrator may change from the database, each under its config path.
 *
 * Anything not listed here is config-only: route prefixes, table names and which routes exist are
 * decided once when the routes are built, and `two_factor.required` is one of those -- it decides
 * whether the enrolment routes exist. Throttles are covered too, by name, through
 * `AuthKitSettingsInterface::throttle()`.
 */
enum PolicySetting: string
{
    case LockoutMaxAttempts = 'lockout.max_attempts';

    case SessionsIdleLockMinutes = 'sessions.idle_lock_minutes';

    case SessionsAbsoluteLifetimeMinutes = 'sessions.absolute_lifetime_minutes';

    case SessionsMaxPerAccount = 'sessions.max_per_account';

    case PasswordsMinLength = 'passwords.min_length';

    case PasswordsMinLengthWithSecondFactor = 'passwords.min_length_with_second_factor';

    case PasswordsMaxLength = 'passwords.max_length';

    case PasswordsCheckBreached = 'passwords.check_breached';

    /**
     * The range a stored value is clamped to, or null for a yes-or-no setting.
     *
     * The bounds are NIST SP 800-63B-4's where it sets one: at most 100 failed attempts before a
     * lock, a password of at least 15 characters as the only factor and 8 beside a second, and at
     * least 64 characters accepted. The rest stop a typing slip from doing harm: a week of idle time,
     * a year of lifetime.
     *
     * @return array{int, int}|null
     */
    public function bounds(): ?array
    {
        return match ($this) {
            self::LockoutMaxAttempts                 => [1, 100],
            self::SessionsIdleLockMinutes            => [1, 10_080],
            self::SessionsAbsoluteLifetimeMinutes    => [1, 525_600],
            self::SessionsMaxPerAccount              => [1, 1_000],
            self::PasswordsMinLength                 => [15, 64],
            self::PasswordsMinLengthWithSecondFactor => [8, 64],
            self::PasswordsMaxLength                 => [64, 1_024],
            self::PasswordsCheckBreached             => null,
        };
    }
}
