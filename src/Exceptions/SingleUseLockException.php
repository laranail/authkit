<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Exceptions;

use RuntimeException;

/**
 * A single-use credential was refused because the configured cache store cannot provide the atomic
 * lock its consumption requires.
 *
 * This is a configuration refusal, not an invalid credential: the code, challenge or link intent is
 * left unconsumed, and no session or token is issued. Configure a lock-capable cache store, or set
 * `laranail.authkit.single_use.require_lock` to false to accept the concurrent-reuse risk.
 */
final class SingleUseLockException extends RuntimeException
{
    public static function forUnsupportedStore(string $store): self
    {
        $name = str_contains($store, '@anonymous') ? 'custom cache store' : $store;

        return new self(sprintf(
            'The cache store [%s] cannot provide atomic locks, so single-use two-factor codes, '
            . 'challenges and identity-link intents cannot be consumed safely. Use a lock-capable '
            . 'cache store (array, database, file, redis or memcached), or set '
            . 'laranail.authkit.single_use.require_lock=false to accept concurrent reuse.',
            $name,
        ));
    }
}
