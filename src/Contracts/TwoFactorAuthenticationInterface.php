<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use NoDiscard;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;

/**
 * The seam in front of `Services\TwoFactorAuthentication`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(TwoFactorAuthenticationInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface TwoFactorAuthenticationInterface
{
    /**
     * Whether this account carries a factor that must be satisfied.
     *
     * It reads no configuration, and that is the point. `two_factor.enabled` gates the enrolment
     * and challenge endpoints; `two_factor.methods.*` gates which methods may be enrolled. Neither
     * may waive a factor the account has already enrolled, because a flag that can is a flag that
     * turns an enrolled second factor off for everyone -- which this method did until the API login
     * stopped consulting it. A registry lookup here ("is a channel still registered?") is the same
     * bug wearing a different mask: if a destination or channel goes away, the account is reachable
     * by recovery code only, which is locked out rather than waved through, and that is correct.
     *
     * A stored value that is not a case returns false, so an unknown or corrupt method fails closed.
     */
    public function enabled(Authenticatable $user): bool;

    /**
     * The method this account has chosen, as a case.
     *
     * Two controllers each unwrapped the raw `two_factor_method` column themselves -- one inline in
     * a JSON payload, one in a private copy -- so the enum-versus-string handling lived twice
     * outside the class that owns the column, and both read a property `Authenticatable` does not
     * declare. A stored value that is not a case reads as NONE, matching `enabled()`: an unknown or
     * corrupt method fails closed.
     */
    public function methodFor(Authenticatable $user): TwoFactorMethod;

    /**
     * The rules a submitted code must satisfy for this account's own method.
     *
     * Derived from the generator rather than written out, so the two cannot drift: a channel code's
     * length is configuration, and hardcoding `size:6` beside a configured length of 8 rejects every
     * code the package issues.
     *
     * @return array<int, string>
     */
    public function codeRulesFor(Authenticatable $user): array;

    /**
     * The rules a proof must satisfy where a recovery code is accepted too: a challenge, a step-up.
     *
     * A bound, not a shape, because the two alternatives have no common form -- six digits or a
     * 21-character recovery code. The bound is computed from both, so a configured channel length
     * outside that range widens it instead of being refused.
     *
     * @return array<int, string>
     */
    public function proofRulesFor(Authenticatable $user): array;

    /**
     * Start or resume TOTP enrollment. The secret remains inactive until confirm() succeeds.
     *
     * Named for its method because a code sent to an address or a phone enrolls differently: there
     * is no secret to show and nothing to scan. `beginChannel()` joins it when those land.
     *
     * @return array{secret: string, qr_code_url: string}
     */
    public function beginTotp(Authenticatable $user): array;

    /** Confirm enrollment and return one-time recovery codes.     *
     * @return array<int, string>|null The fresh recovery codes, or null when the code was refused.
     */
    #[NoDiscard('the recovery codes are returned once, and null means the factor was not confirmed')]
    public function confirm(Authenticatable $user, string $code): ?array;

    /**
     * Start enrolment with a delivered code, and send the first one.
     *
     * The method is written immediately and `two_factor_confirmed_at` is left null, so `confirm()`
     * knows which method is being enrolled with no fifth column and no cache entry. `enabled()`
     * requires a confirmation, so the factor is inert until the user proves the channel works --
     * exactly what the TOTP path already does with an unconfirmed secret.
     *
     * Sending is last. A delivery failure leaves the method written and unconfirmed, which is inert
     * and retryable; the reverse order would mint and send a code against a method the account is
     * not enrolling.
     *
     * @return array{method: string, destination_hint: string, code_expires_in: int, resend_available_in: int}
     */
    public function beginChannel(Authenticatable $user, TwoFactorMethod $method): array;

    /**
     * Send another code for a step already under way, returning the masked destination.
     *
     * The store replaces the identifier's previous code, so a resend is idempotent by construction
     * and needs no separate invalidation.
     */
    public function sendCode(Authenticatable $user, OneTimeCodePurpose $purpose): string;

    /**
     * @deprecated Use beginTotp(). Kept because `laranail/authkit-preset` and applications call it;
     *             may be removed in the next minor after 0.1.
     *
     * @return array{secret: string, qr_code_url: string}
     */
    public function begin(Authenticatable $user): array;

    /**
     * Consume a factor at the login challenge: either a TOTP code or a single-use recovery code.
     *
     * Three proofs, three names. The enrolment proof is `confirm()`, which already has its own name
     * and its own body. These two share a body today and will not: a channel challenge consumes a
     * code that was sent when the challenge was issued, while a step-up has to mint and send its
     * own. A boolean parameter switching that is two methods, so they are two methods now, before
     * the behaviour divides.
     *
     * A failed proof counts toward `AccountLockoutInterface`; a successful one clears partial
     * failures when the account is not locked. `$guard` names the lockout guard and defaults to
     * `laranail.authkit.guard` when omitted.
     */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function verifyChallenge(Authenticatable $user, string $code, ?string $guard = null): bool;

    /**
     * Consume a factor to authorize a privileged change: disabling it, or rotating recovery codes.
     *
     * The same failure accounting applies as at a login challenge: a failed proof counts toward
     * the account's lockout counter and a successful one clears partial failures.
     */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function verifyStepUp(Authenticatable $user, string $code): bool;

    /**
     * @deprecated Use verifyChallenge() at a login challenge or verifyStepUp() to authorize a
     *             change. Kept because `laranail/authkit-preset` and applications call it; may be
     *             removed in the next minor after 0.1.
     */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function verify(Authenticatable $user, string $code): bool;

    public function disable(Authenticatable $user): void;

    /**
     * @return array<int, string>
     */
    public function recoveryCodes(Authenticatable $user): array;

    /**
     * @return array<int, string>
     */
    public function rotateRecoveryCodes(Authenticatable $user): array;
}
