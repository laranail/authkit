<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * An account's earlier usernames, kept while `usernames.history` is on.
 *
 * Built the way `PasswordHistoryInterface` is -- a rule, a remember, a timeline and a forget -- and
 * different from it in two ways that matter.
 *
 * **The values are kept in clear.** A password history keeps hashes, because a hash answers the only
 * question asked of it ("is this the same password?") and keeping the value would be a disclosure
 * with no capability behind it. A username is not a secret, and the question asked here cannot be
 * answered by a digest alone in any useful way: the point is that `@ama` released last week is not
 * handed to somebody else immediately, which is a question about a handle, not about an account.
 *
 * **There is no optional package behind it.** Password history delegates to
 * laranail/password-history. This store is authkit's own table, created by the migration that
 * creates every other table authkit owns.
 */
interface UsernameHistoryInterface
{
    /**
     * The rule that refuses a username another account released recently, or null while history is
     * off. The account's own earlier handles are never refused: taking your old name back is not
     * impersonation.
     */
    public function rule(Authenticatable $user): ?ValidationRule;

    /**
     * Whether some other account held this username inside the reserve window.
     *
     * False while history is off, and false for a handle this account held itself.
     */
    public function heldByAnother(string $username, Authenticatable $user): bool;

    /**
     * Remember a username the account has just stopped using. Call it in the transaction that
     * writes the new one, before the column changes.
     */
    public function remember(Authenticatable $user, string $username): void;

    /**
     * When the account's username changed, newest first, or null while history is off.
     *
     * @return list<CarbonImmutable>|null
     */
    public function changedAt(Authenticatable $user): ?array;

    /**
     * The earliest moment the account may change its username again, or null when it may now.
     *
     * Read from `username_set_at` and `usernames.change_every_days`, so it answers with no history
     * at all -- a cooldown is about how recently this account chose, not about who else held the
     * handle.
     */
    public function changeAllowedAt(Authenticatable $user): ?CarbonImmutable;

    /**
     * Drop everything remembered for the account, as deleting it does.
     *
     * Runs whether or not history is on, so turning it off later leaves nothing behind.
     */
    public function forget(Authenticatable $user): void;
}
