<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Illuminate\Contracts\Config\Repository as Config;
use Simtabi\Laranail\AuthKit\Contracts\AuthKitSettingsInterface;

/**
 * A guard's own security policy, over the application's.
 *
 * `registerGuard()` writes it under `laranail.authkit.guard_policies.<guard>`. A value the guard
 * does not set is the application's.
 */
final readonly class GuardPolicy
{
    public function __construct(
        private AuthKitSettingsInterface $settings,
        private Config $config,
    ) {}

    /** A limit, in the setting's own unit, or null when the guard has none. */
    public function limit(PolicySetting $setting, string $guard): ?int
    {
        $own = $this->config->get('laranail.authkit.guard_policies.' . $guard . '.' . $setting->value);

        return self::positive($own ?? $this->settings->integer($setting));
    }

    /**
     * The application's limit and every guard's, for a decision that cannot know the guard.
     *
     * @return non-empty-list<?int>
     */
    public function everyMinutes(PolicySetting $setting): array
    {
        $values = [self::positive($this->settings->integer($setting))];

        foreach (array_keys((array) $this->config->get('laranail.authkit.guard_policies', [])) as $guard) {
            $values[] = $this->limit($setting, (string) $guard);
        }

        return $values;
    }

    private static function positive(mixed $value): ?int
    {
        return is_numeric($value) && (int) $value > 0 ? (int) $value : null;
    }
}
