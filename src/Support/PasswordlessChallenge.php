<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

/**
 * What `start` returns, and deliberately all it returns.
 *
 * **No destination hint.** After a password, a masked hint is useful and costs nothing -- the
 * caller has already proved they hold the credential. Here there is no such proof, so a hint would
 * hand the registered address of any account to anyone who can guess an identifier. The two-factor
 * challenge carries one for exactly that reason and this does not.
 */
final readonly class PasswordlessChallenge
{
    public function __construct(
        public string $challengeToken,
        public int $expiresIn,
        public int $codeExpiresIn,
        public int $resendAvailableIn,
    ) {}

    /** @return array{challenge_token: string, expires_in: int, code_expires_in: int, resend_available_in: int} */
    public function toArray(): array
    {
        return [
            'challenge_token'     => $this->challengeToken,
            'expires_in'          => $this->expiresIn,
            'code_expires_in'     => $this->codeExpiresIn,
            'resend_available_in' => $this->resendAvailableIn,
        ];
    }
}
