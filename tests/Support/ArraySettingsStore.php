<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Support;

use Throwable;
use Simtabi\Laranail\AuthKit\Contracts\SettingsStoreInterface;

/** A settings store held in memory, standing in for a database table an administrator writes to. */
final class ArraySettingsStore implements SettingsStoreInterface
{
    /** @var array<string, mixed> */
    public array $values = [];

    public ?Throwable $failure = null;

    public function find(string $key): mixed
    {
        if ($this->failure !== null) {
            throw $this->failure;
        }

        return $this->values[$key] ?? null;
    }
}
