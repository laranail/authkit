<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Simtabi\Laranail\AuthKit\Exceptions\SingleUseLockException;

/**
 * Resolves the atomic lock a single-use credential must be consumed under.
 *
 * Two-factor confirmation/challenges and identity-link intents all read, prove and then write or
 * delete the used state. Without a lock two concurrent requests can both read the unused value
 * before either records it as spent, and both succeed from one single-use code, challenge or link
 * token. A cache store that is not a `LockProvider` -- Laravel ships `apc`, `session` and
 * `storage` in that category -- therefore fails closed by default instead of silently degrading.
 *
 * `laranail.authkit.single_use.require_lock` can be set to false as an explicit, documented
 * opt-out. The flow then still locks whenever the store can, and only falls back to the old
 * unlocked path on a store that cannot lock at all. The default is true because the unsafe case is
 * silent and only appears under concurrency.
 */
final class SingleUseLock
{
    public function __construct(private ConfigRepository $config) {}

    /**
     * @throws SingleUseLockException when locking is required and this store cannot provide it
     */
    public function providerFor(CacheRepository $cache): ?LockProvider
    {
        $store = $cache->getStore();

        if ($store instanceof LockProvider) {
            return $store;
        }

        if ($this->required()) {
            throw SingleUseLockException::forUnsupportedStore($store::class);
        }

        return null;
    }

    public function required(): bool
    {
        return (bool) $this->config->get('laranail.authkit.single_use.require_lock', true);
    }
}
