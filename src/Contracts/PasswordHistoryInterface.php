<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * An account's earlier passwords, kept by laranail/password-history while `passwords.history` is on.
 *
 * Only hashes are kept, and only of passwords the holder chose: a password a provider or a claim
 * wrote is not one anybody could reuse. docs/passwords.md has the why.
 */
interface PasswordHistoryInterface
{
    /**
     * The rule that refuses a password this account has used before, its current one included, or
     * null while history is off.
     */
    public function rule(Authenticatable $user): ?ValidationRule;

    /**
     * The hash to remember once the account's password changes: null while history is off, when
     * the account has no password, or when nobody chose the one it has. Read it before writing the
     * new password.
     */
    public function outgoing(Authenticatable $user): ?string;

    /** Remember a replaced password's hash. Call it in the transaction that writes the new one. */
    public function remember(Authenticatable $user, string $hash): void;

    /**
     * Drop everything remembered for the account, as deleting or claiming it does. Runs whenever
     * laranail/password-history is installed, so turning history off later leaves nothing behind.
     */
    public function forget(Authenticatable $user): void;

    /**
     * When the account's password changed, newest first, or null while history is off or its store
     * keeps no times. Never a hash.
     *
     * @return list<CarbonImmutable>|null
     */
    public function changedAt(Authenticatable $user): ?array;
}
