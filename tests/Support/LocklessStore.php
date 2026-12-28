<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Support;

use Illuminate\Cache\Repository;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Support\Facades\Cache;

/**
 * A cache store that is not a `LockProvider`.
 *
 * Three of the stores Laravel ships are in this category: `ApcStore`, `SessionStore` and
 * `StorageStore`. None declares `lock()` or `__call`, so calling `$cache->lock()` on one fails with
 * PHP's `Error: Call to undefined method` rather than a catchable cache exception. This stand-in is
 * registered as a real driver so code resolves the same repository shape it would in production.
 */
final class LocklessStore implements Store
{
    /** @var array<string, mixed> */
    private array $items = [];

    public static function activate(string $name = 'locklessprobe'): void
    {
        $store = new self;

        // Register it as a real driver rather than swapping the facade root: the facade must stay a
        // CacheManager, because code elsewhere calls manager methods such as driver().
        Cache::extend($name, fn (): Repository => Cache::repository($store));
        config()->set("cache.stores.{$name}", ['driver' => $name]);
        config()->set('cache.default', $name);
        Cache::forgetDriver($name);

        // `cache.store` is a singleton built from the default driver when first resolved. Forget it
        // so a test that switches stores after resolving a service still gets the new store.
        app()->forgetInstance('cache.store');
    }

    public function get($key)
    {
        return $this->items[$key] ?? null;
    }

    public function many(array $keys)
    {
        $out = [];
        foreach ($keys as $k) {
            $out[$k] = $this->get($k);
        }

        return $out;
    }

    public function put($key, $value, $seconds)
    {
        $this->items[$key] = $value;

        return true;
    }

    public function putMany(array $values, $seconds)
    {
        foreach ($values as $k => $v) {
            $this->put($k, $v, $seconds);
        }

        return true;
    }

    public function increment($key, $value = 1)
    {
        return $this->items[$key] = (int) ($this->items[$key] ?? 0) + $value;
    }

    public function decrement($key, $value = 1)
    {
        return $this->increment($key, -$value);
    }

    public function forever($key, $value)
    {
        return $this->put($key, $value, 0);
    }

    public function touch($key, $seconds)
    {
        return true;
    }

    public function forget($key)
    {
        unset($this->items[$key]);

        return true;
    }

    public function flush()
    {
        $this->items = [];

        return true;
    }

    public function getPrefix()
    {
        return '';
    }
}
