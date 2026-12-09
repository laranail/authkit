<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use RuntimeException;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;

/**
 * Builds the opaque identifier a code is stored under.
 *
 * `Services\OneTimeCodes` knows only an opaque string, deliberately: it has no idea what a user, a
 * guard or a purpose is. This is what turns an account, a step and a method into that string, and
 * three properties follow from the inputs, each with its own guard:
 *
 * - **A code is bound to its purpose.** An enrolment code cannot complete a login, and a login code
 *   cannot authorize disabling the factor it just satisfied.
 * - **A code is bound to its account.** The account key distinguishes the same id in two tables, so
 *   a code for user 5 in one table is not a code for user 5 in another.
 * - **No address or phone number is ever stored.** The destination is not an input, so the code
 *   table holds no contact data at all -- the same digest-only discipline the suspicious-login
 *   feature already states.
 *
 * Keyed with `app.key`, so rotating it invalidates every outstanding code. That is the same
 * fail-closed behaviour `TwoFactorAuthentication::decrypt()` already gives a TOTP secret, and it
 * costs nothing: a code lives minutes.
 *
 * The version prefix exists so a future change of shape cannot silently accept codes minted under
 * the old one -- it would produce different identifiers, which reads as "no code" rather than as a
 * match.
 */
final class OneTimeCodeIdentity
{
    private const string VERSION = 'authkit.v1';

    public function __construct(
        private Repository $config,
        private AccountKey $accountKey,
    ) {}

    public function for(
        Authenticatable $user,
        OneTimeCodePurpose $purpose,
        TwoFactorMethod $method,
        ?string $guard = null,
    ): string {
        $guard ??= (string) $this->config->get('laranail.authkit.guard', 'web');
        $key = (string) $this->config->get('app.key');

        if ($key === '') {
            throw new RuntimeException('The application key [app.key] is not set; one-time codes cannot be stored safely.');
        }

        return hash_hmac('sha256', implode("\0", [
            self::VERSION,
            $purpose->value,
            $this->accountKey->for($user, $guard),
            $method->value,
        ]), $key);
    }
}
