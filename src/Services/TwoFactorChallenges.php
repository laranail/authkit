<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Repository as Cache;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorChallengesInterface;

/**
 * Mints the short-lived token that stands between a proved first factor and a second one.
 *
 * Extracted because it now has two callers -- the password login and sign-in by code -- and both
 * must land in the **same** cache namespace, so that one `Api\TwoFactorChallengeController`
 * consumes either. Two inline copies of a cache key is how the two would silently drift apart, and
 * the symptom would be a challenge token the challenge endpoint reports as expired.
 *
 * The cache holds the token's digest, never the token: a cache dump is then not a list of usable
 * challenge tokens.
 */
final class TwoFactorChallenges implements TwoFactorChallengesInterface
{
    public function __construct(
        private Repository $config,
        private Cache $cache,
    ) {}

    public static function keyFor(string $token): string
    {
        return 'authkit:two-factor:challenge:' . hash('sha256', $token);
    }

    /** A digest of the password the first factor was proved against, so a new one ends the challenge. */
    public static function passwordDigest(Authenticatable $user): string
    {
        return hash('sha256', (string) $user->getAuthPassword());
    }

    /** @return array{challenge_token: string, expires_in: int} */
    public function issue(Authenticatable $user, string $guard): array
    {
        $token = bin2hex(random_bytes(32));
        $minutes = max(1, (int) $this->config->get('laranail.authkit.two_factor.challenge_expiration_minutes', 5));
        $expiresAt = now()->addMinutes($minutes);

        $this->cache->put(
            self::keyFor($token),
            [
                'user_id'    => $user->getAuthIdentifier(),
                'guard'      => $guard,
                'password'   => self::passwordDigest($user),
                'attempts'   => 0,
                'expires_at' => $expiresAt->getTimestamp(),
            ],
            $expiresAt,
        );

        return ['challenge_token' => $token, 'expires_in' => $minutes * 60];
    }
}
