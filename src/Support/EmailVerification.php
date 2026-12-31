<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Auth\Access\AuthorizationException;

/**
 * Whether an account's address is still unproven, asked the way Laravel's own `verified`
 * middleware asks it.
 *
 * An application says it verifies addresses by implementing `MustVerifyEmail` on its user model;
 * `EnsureEmailIsVerified` reads exactly that, and so does this, for every class naming the same
 * row. A model without the contract has
 * no proven addresses and no unproven ones either, so nothing here changes how it behaves -- which
 * also means this protection needs the contract, and `docs/pre-registered-accounts.md` says so.
 *
 * Until the address is proven, every way into the account came from whoever registered it, and
 * that need not be the address's owner. Two rules follow, and both read this class: no new way in
 * may be added (`assertVerified()`), and the first proof of the mailbox removes the ones already
 * there (`Actions\ClaimAccount`).
 */
final class EmailVerification
{
    public static function pending(?object $user): bool
    {
        $subject = self::subject($user);

        return $subject !== null && ! $subject->hasVerifiedEmail();
    }

    /**
     * The account as the class that says its address must be proven: the user itself, or another
     * class naming the same row ({@see SharedAccounts}). Null when none of them does.
     */
    public static function subject(?object $user): ?MustVerifyEmail
    {
        if ($user instanceof MustVerifyEmail) {
            return $user;
        }

        if ($user instanceof Model) {
            foreach (SharedAccounts::of($user) as $account) {
                if ($account instanceof MustVerifyEmail) {
                    return $account;
                }
            }
        }

        return null;
    }

    /**
     * Refuse a new way into an account whose address is unproven.
     *
     * A 403, as the framework's `verified` middleware answers, and for the same reason: the
     * account is real and signed in, and the one thing it lacks is a proven address.
     *
     * @throws AuthorizationException
     */
    public static function assertVerified(?object $user): void
    {
        if (self::pending($user)) {
            throw new AuthorizationException(__('laranail/authkit::messages.email_unverified'));
        }
    }
}
