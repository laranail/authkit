<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

interface OneTimeCodeChannelRegistryInterface
{
    public function register(string $name, OneTimeCodeChannelInterface $channel): void;

    public function has(string $name): bool;

    /** @return list<string> */
    public function names(): array;

    /** Null when nothing is registered under the name, so a caller can classify rather than catch. */
    public function get(string $name): ?OneTimeCodeChannelInterface;
}
