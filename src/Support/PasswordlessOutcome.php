<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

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

    public function requiresSecondFactor(): bool
    {
        return $this->twoFactor !== null;
    }
}
