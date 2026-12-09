<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use RuntimeException;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Simtabi\Laranail\AuthKit\Contracts\SettingsStoreInterface;

/**
 * Policy values kept in laranail/settings, under `settings.prefix` (`authkit.lockout.max_attempts`).
 *
 * laranail/settings is suggested, not required, so its contract is named by string and resolved
 * only when a value is asked for. Its own gates, audit trail and history apply to every write.
 */
final class LaranailSettingsStore implements SettingsStoreInterface
{
    public const string CONTRACT = 'Simtabi\\Laranail\\Settings\\Contracts\\Settings';

    public function __construct(
        private Container $container,
        private Repository $config,
    ) {}

    public static function prefix(Repository $config): string
    {
        return trim((string) $config->get('laranail.authkit.settings.prefix', 'authkit'), '.');
    }

    public function find(string $key): mixed
    {
        if (! $this->container->bound(self::CONTRACT)) {
            throw new RuntimeException('laranail.authkit.settings.store is laranail-settings, but laranail/settings is not installed or its service provider is not registered.');
        }

        return $this->container->make(self::CONTRACT)->get(self::prefix($this->config) . '.' . $key);
    }
}
