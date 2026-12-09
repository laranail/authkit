<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Simtabi\Laranail\AuthKit\Enums\PolicySetting;

/**
 * Every policy value the package reads per request: the config file's, unless the settings store
 * holds one for the same key, which is then clamped to the setting's bounds.
 *
 * A stored value can tighten or loosen a setting within its bounds, and can turn on one the config
 * leaves off. It cannot turn one off: the store answering "nothing" means "use the config".
 */
interface AuthKitSettingsInterface
{
    /** A whole-number setting, or null where it is off. */
    public function integer(PolicySetting $setting): ?int;

    /** A yes-or-no setting; `$default` where neither the store nor the config holds one. */
    public function boolean(PolicySetting $setting, bool $default): bool;

    /**
     * The budget of one named API throttle (`throttles.<name>`), falling back to the defaults
     * given for a name the config does not list.
     *
     * @return array{max_attempts: int, decay_minutes: int}
     */
    public function throttle(string $name, int $maxAttempts, int $decayMinutes): array;
}
