<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * A policy value the package reads -- lockout threshold, a throttle, a session time, a password
 * rule -- was changed or removed in the settings store. A change there can weaken security, so it
 * is announced for an audit log to keep. Carries the key, never the value.
 */
final readonly class PolicySettingChanged
{
    /** @param string $key the config path, such as `lockout.max_attempts` */
    public function __construct(
        public string $key,
        public string $scope,
    ) {}
}
