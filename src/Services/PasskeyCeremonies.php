<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Laravel\Passkeys\Passkeys;
use Illuminate\Contracts\Cache\Repository as Cache;
use Simtabi\Laranail\AuthKit\Contracts\PasskeyCeremoniesInterface;

final class PasskeyCeremonies implements PasskeyCeremoniesInterface
{
    /** Added to the WebAuthn timeout, for the round trip after the authenticator answers. */
    private const int GRACE_SECONDS = 30;

    public function __construct(private Cache $cache) {}

    public function begin(string $purpose, string $options, ?string $owner = null): array
    {
        $token = bin2hex(random_bytes(32));
        $ttl = max(1, intdiv(Passkeys::timeout(), 1000)) + self::GRACE_SECONDS;

        $this->cache->put($this->key($purpose, $token), ['options' => $options, 'owner' => $owner ?? ''], $ttl);

        return ['ceremony_token' => $token, 'expires_in' => $ttl];
    }

    public function take(string $purpose, string $token, ?string $owner = null): ?string
    {
        // Pulled before the owner is compared: a token is spent by its first use, whoever made it,
        // so it cannot be tried against one account after another.
        $entry = $this->cache->pull($this->key($purpose, $token));

        if (! is_array($entry) || ! is_string($entry['options'] ?? null) || ! hash_equals((string) ($entry['owner'] ?? ''), $owner ?? '')) {
            return null;
        }

        return $entry['options'];
    }

    /** Hashed, so the cache never holds a token a client could replay. */
    private function key(string $purpose, string $token): string
    {
        return 'laranail-authkit:passkey-ceremony:' . hash('sha256', $purpose . '|' . $token);
    }
}
