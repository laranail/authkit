<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Session\Session;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Contracts\Config\Repository as Config;

/**
 * Ends an account's browser sessions on any session driver, where the password does not change.
 *
 * A new password ends them through the hash each session stores. An email change has no new hash,
 * and only the `database` driver has rows to delete, so the account gets a new mark instead and a
 * session carrying an older one is signed out on its next request. The mark lives in the cache: a
 * flushed cache forgets it, and the sessions it had not yet ended go on.
 */
final readonly class SessionRevocations
{
    public function __construct(
        private Cache $cache,
        private Config $config,
        private AccountKey $accounts,
    ) {}

    /** End every session of this account that is not stamped after this call. */
    public function revoke(Authenticatable $user): void
    {
        $this->cache->forever($this->key($user, (string) $this->config->get('laranail.authkit.guard', 'web')), bin2hex(random_bytes(16)));
    }

    /** Record that this session is as recent as the account's last revocation. */
    public function stamp(Session $session, string $guard, Authenticatable $user): void
    {
        $mark = $this->cache->get($this->key($user, $guard));

        is_string($mark)
            ? $session->put($this->sessionKey($guard), $mark)
            : $session->forget($this->sessionKey($guard));
    }

    public function revoked(Session $session, string $guard, Authenticatable $user): bool
    {
        $mark = $this->cache->get($this->key($user, $guard));

        return is_string($mark) && $session->get($this->sessionKey($guard)) !== $mark;
    }

    private function key(Authenticatable $user, string $guard): string
    {
        return 'authkit:sessions-ended:' . $this->accounts->for($user, $guard);
    }

    private function sessionKey(string $guard): string
    {
        return 'authkit_sessions_mark_' . $guard;
    }
}
