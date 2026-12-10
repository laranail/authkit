<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use RuntimeException;
use SensitiveParameter;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Whether an account must change its password before it does anything else.
 *
 * NIST SP 800-63B-4 3.1.1.2 asks for a forced change on evidence that a password is compromised.
 * The flag is a nullable `password_change_required_at` timestamp on the users table, added by the
 * publish-only `laranail::authkit-password-change-migrations` migration. Every read tolerates the
 * column being absent: an application that has not published it has no flagged accounts.
 */
interface PasswordChangeRequirementsInterface
{
    /**
     * Flag the account, and announce it with `PasswordChangeRequired`. An account already flagged
     * keeps its first timestamp and announces nothing.
     *
     * @return bool whether the account was newly flagged
     *
     * @throws RuntimeException when the users table has no `password_change_required_at` column
     */
    public function flag(Authenticatable $user, string $reason): bool;

    /** Lift the flag. Called when the password is updated or reset; does nothing when unflagged. */
    public function clear(Authenticatable $user): void;

    /** Whether the account is flagged. False when the column does not exist. */
    public function isRequired(Authenticatable $user): bool;

    /**
     * Flag the account with reason `breached` when $password, which just signed in, is in Have I
     * Been Pwned's corpus -- only while `passwords.require_change_when_breached` and
     * `passwords.check_breached` are both on and the column exists. An unreachable service flags
     * nothing, as the breach check at registration lets the password through.
     *
     * @return bool whether the account was newly flagged
     */
    public function flagIfBreached(Authenticatable $user, #[SensitiveParameter] string $password): bool;
}
