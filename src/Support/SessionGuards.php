<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Config\Repository as Config;

/**
 * The configured guards that keep their sign-in in the session.
 *
 * Looking at every one rather than only the default guard is what makes password-change session
 * invalidation work on a multi-guard application: a route protected by `auth:admin` may have no
 * user on the default `web` guard, and Laravel's own `auth.session` middleware only checks the
 * default guard.
 */
final readonly class SessionGuards
{
    public function __construct(
        private AuthFactory $auth,
        private Config $config,
    ) {}

    /** @return array<string, SessionGuard> guard name => resolved session guard */
    public function all(): array
    {
        $guards = [];

        foreach ((array) $this->config->get('auth.guards', []) as $name => $definition) {
            if (! is_string($name) || ! is_array($definition) || ($definition['driver'] ?? null) !== 'session') {
                continue;
            }

            $guard = $this->auth->guard($name);

            if ($guard instanceof SessionGuard) {
                $guards[$name] = $guard;
            }
        }

        return $guards;
    }
}
