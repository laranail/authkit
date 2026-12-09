<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

/**
 * Holds a WebAuthn ceremony's options between the two requests of a token client.
 *
 * A browser keeps them in its session, as Fortify's routes do. A token client has none, so the
 * server keeps them, under a random ceremony token the client returns with the credential. Each is
 * used once and expires with the ceremony.
 */
interface PasskeyCeremoniesInterface
{
    /**
     * Keep serialised options and hand back the token that redeems them.
     *
     * @param string|null $owner the account a registration belongs to, so another account's
     *                           token cannot complete it
     *
     * @return array{ceremony_token: string, expires_in: int}
     */
    public function begin(string $purpose, string $options, ?string $owner = null): array;

    /** The options a ceremony token was issued with, consuming it; null if unknown, used, expired or another owner's. */
    public function take(string $purpose, string $token, ?string $owner = null): ?string;
}
