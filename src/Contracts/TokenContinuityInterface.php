<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use DateTimeInterface;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Keeps session limits across a token refresh.
 *
 * A refresh grant issues a new token, which on its own starts unlocked with a new lifetime. The
 * adapter that handles the grant (authkit-oauth, for Passport) calls this so the successor carries
 * its predecessor's lock, idle time and start.
 */
interface TokenContinuityInterface
{
    /**
     * For tokens named by `oauth_access_token_id`, as Passport's are.
     *
     * @param DateTimeInterface $previousIssuedAt used when the predecessor never made a request
     */
    public function continueToken(Authenticatable $user, string $previousTokenId, string $nextTokenId, DateTimeInterface $previousIssuedAt): void;
}
