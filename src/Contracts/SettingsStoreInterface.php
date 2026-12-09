<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

/**
 * Where an administrator's policy values are kept, when they are kept outside the config file.
 *
 * Bind your own to read them from your own table. `AuthKitSettingsInterface` asks it for one key
 * at a time, by its config path (`lockout.max_attempts`), and does the clamping itself, so an
 * implementation only fetches.
 */
interface SettingsStoreInterface
{
    /**
     * The stored value, or null when nothing is stored for the key.
     *
     * Throw when the store cannot be read. The caller then uses the config value and reports the
     * exception, so an outage is visible rather than read as "nothing stored".
     */
    public function find(string $key): mixed;
}
