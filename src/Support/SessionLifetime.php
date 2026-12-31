<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Session\Session;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Illuminate\Contracts\Config\Repository as Config;
use Simtabi\Laranail\AuthKit\Contracts\AuthKitSettingsInterface;

/** `sessions.absolute_lifetime_minutes` for a browser sign-in, on any route. */
final readonly class SessionLifetime
{
    public function __construct(
        private AuthKitSettingsInterface $settings,
        private Config $config,
    ) {}

    /** Whether this guard's sign-in in the session is past the lifetime. */
    public function ended(Session $session, string $guard): bool
    {
        $minutes = $this->settings->integer(PolicySetting::SessionsAbsoluteLifetimeMinutes);

        if ($minutes === null || $minutes < 1) {
            return false;
        }

        // Signed in before this was set: counted from now.
        $stamp = SessionStamp::read($session, $guard, $guard === (string) $this->config->get('laranail.authkit.guard', 'web'))
            ?? SessionStamp::start($session, $guard);

        return now()->getTimestamp() - $stamp['started_at'] >= $minutes * 60;
    }
}
