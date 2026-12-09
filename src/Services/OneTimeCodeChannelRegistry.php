<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelRegistryInterface;

/**
 * The channels a code can be delivered through, in the shape of `TokenIssuerRegistry`.
 *
 * Bound as a singleton for the reason that binding already states: registrations accumulate from
 * this package's provider and from a consumer's, so a registry resolved afresh per call would be
 * empty for whoever did not register it.
 */
class OneTimeCodeChannelRegistry implements OneTimeCodeChannelRegistryInterface
{
    /** @var array<string, OneTimeCodeChannelInterface> */
    private array $channels = [];

    public function register(string $name, OneTimeCodeChannelInterface $channel): void
    {
        $this->channels[$name] = $channel;
    }

    public function has(string $name): bool
    {
        return isset($this->channels[$name]);
    }

    /** @return list<string> */
    public function names(): array
    {
        return array_keys($this->channels);
    }

    public function get(string $name): ?OneTimeCodeChannelInterface
    {
        return $this->channels[$name] ?? null;
    }
}
