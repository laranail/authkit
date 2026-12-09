<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use LogicException;

/**
 * Either a token, or a second-factor challenge -- never both, and never neither.
 *
 * The two are mutually exclusive by construction rather than by the controller remembering to
 * check: `token` is set only on the path where the account has no enrolled factor, and
 * `twoFactor` only on the path where it has one. A code sent to a registered address proves
 * possession of that mailbox or number, which is what a password reset already proves; it is not a
 * second factor, and it must never stand in for one.
 */
final readonly class PasswordlessOutcome
{
    /** @param array{challenge_token: string, expires_in: int}|null $twoFactor */
    private function __construct(
        public ?TokenResult $token,
        public ?array $twoFactor,
    ) {}

    public static function signedIn(TokenResult $token): self
    {
        return new self(token: $token, twoFactor: null);
    }

    /** @param array{challenge_token: string, expires_in: int} $challenge */
    public static function needsSecondFactor(array $challenge): self
    {
        return new self(token: null, twoFactor: $challenge);
    }

    /**
     * The token of a signed-in outcome.
     *
     * `token` is nullable because the challenge path carries none, which is the point of this class
     * -- but it left the controller reading `?TokenResult` on the branch where a token is
     * guaranteed. `signedIn()` is the only constructor that sets it, so this is total there and
     * refuses everywhere else. The same shape as `AuthResult::authenticated()`, for the same reason.
     *
     * `$token` stays public and unchanged beside it.
     */
    public function signedInToken(): TokenResult
    {
        if ($this->token === null) {
            throw new LogicException(
                'laranail/authkit read the token of a passwordless outcome that requires a second '
                . 'factor; only a signed-in outcome carries one.',
            );
        }

        return $this->token;
    }

    public function requiresSecondFactor(): bool
    {
        return $this->twoFactor !== null;
    }
}
