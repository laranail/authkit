<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Simtabi\Laranail\AuthKit\Contracts\SettingsStoreInterface;

/** The default store: nothing is stored, so every policy value is the config file's. */
final class NullSettingsStore implements SettingsStoreInterface
{
    public function find(string $key): mixed
    {
        return null;
    }
}
