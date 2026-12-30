<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Throwable;
use Illuminate\Support\Str;
use Illuminate\Http\Request;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Auth\Middleware\RedirectIfAuthenticated;
use Illuminate\Contracts\Config\Repository as ConfigRepository;

/**
 * Resolves the guard the current request actually belongs to.
 *
 * `AuthKit::guard()` is the application's configured primary guard and stays the fallback for
 * requests that do not name one. It is not the active guard on a second mount: an admin route
 * authenticated with `auth:admin` (or a guest route on the same mount, with `guest:admin`) is
 * `admin` even while the request's session also carries a signed-in `web` user. Reading the
 * configured guard there validated the wrong person's password and signed the wrong session out.
 *
 * Route middleware is the durable signal: the mount names its guard on every route, while the
 * auth manager's default driver is mutable state that later middleware or an earlier request in
 * a long-lived process can change. When the route names more than one guard, as the token API
 * does for `auth:sanctum,passport`, the authenticated guard is chosen the same way Laravel's
 * `Authenticate` middleware chose it. Guest routes keep their named guard so registration and
 * sign-in on an additional mount still use that mount's guard.
 *
 * A request attribute or route default named `guard` can state the guard explicitly, for an
 * application that mounts routes where middleware does not name one.
 */
final readonly class ActiveGuard
{
    public const string REQUEST_ATTRIBUTE = 'laranail_authkit_guard';

    public function __construct(
        private AuthFactory $auth,
        private ConfigRepository $config,
        private Request $request,
    ) {}

    public function resolve(?Request $request = null): string
    {
        $request ??= $this->request;

        $explicit = $request->attributes->get(self::REQUEST_ATTRIBUTE);

        if (is_string($explicit) && trim($explicit) !== '') {
            return trim($explicit);
        }

        $route = $request->route();

        if ($route !== null) {
            $default = $route->defaults['guard'] ?? null;

            if (is_string($default) && trim($default) !== '') {
                return trim($default);
            }

            $authenticated = [];
            $guests = [];
            $defaultAuthentication = false;

            foreach ($route->gatherMiddleware() as $middleware) {
                if (! is_string($middleware) || $middleware === '') {
                    continue;
                }

                [$name, $parameters] = array_pad(explode(':', $middleware, 2), 2, null);

                if (! is_string($name) || $name === '') {
                    continue;
                }

                if ($this->isAuthenticationMiddleware($name)) {
                    $guards = $this->guardsFrom($parameters);

                    if ($guards === []) {
                        $defaultAuthentication = true;
                    } else {
                        $authenticated = [...$authenticated, ...$guards];
                    }
                } elseif ($this->isGuestMiddleware($name)) {
                    $guests = [...$guests, ...$this->guardsFrom($parameters)];
                }
            }

            if ($authenticated !== []) {
                return $this->choose($authenticated);
            }

            if ($guests !== []) {
                return $this->choose($guests);
            }

            if ($defaultAuthentication) {
                return $this->defaultDriver();
            }

            // A public route on the API that names no guard (login, registration) validates
            // against the configured primary guard, never a guard left default by an earlier
            // token-authenticated request in the same process.
            return $this->configured();
        }

        return $this->fallback();
    }

    /** @param list<string> $candidates */
    private function choose(array $candidates): string
    {
        $candidates = array_values(array_unique($candidates));

        if (count($candidates) === 1) {
            return $candidates[0];
        }

        foreach ($candidates as $candidate) {
            try {
                if ($this->auth->guard($candidate)->check()) {
                    return $candidate;
                }
            } catch (Throwable) {
                // A named guard the application has not configured cannot be the active one.
            }
        }

        $default = $this->auth->getDefaultDriver();

        if (is_string($default) && in_array($default, $candidates, true)) {
            return $default;
        }

        return $candidates[0];
    }

    private function fallback(): string
    {
        $default = $this->defaultDriver();

        try {
            if ($this->auth->guard($default)->check()) {
                return $default;
            }
        } catch (Throwable) {
            // Fall through to the configured guard when the default cannot be resolved.
        }

        return $this->configured();
    }

    private function defaultDriver(): string
    {
        $default = $this->auth->getDefaultDriver();

        return is_string($default) && $default !== '' ? $default : $this->configured();
    }

    private function configured(): string
    {
        $configured = $this->config->get('laranail.authkit.guard', 'web');

        return is_string($configured) && $configured !== '' ? $configured : 'web';
    }

    private function isAuthenticationMiddleware(string $name): bool
    {
        return $name === 'auth'
            || $name === Authenticate::class
            || Str::endsWith($name, '\\Authenticate');
    }

    private function isGuestMiddleware(string $name): bool
    {
        return $name === 'guest'
            || $name === RedirectIfAuthenticated::class
            || Str::endsWith($name, '\\RedirectIfAuthenticated');
    }

    /** @return list<string> */
    private function guardsFrom(?string $parameters): array
    {
        if ($parameters === null || trim($parameters) === '') {
            return [];
        }

        $guards = array_map(trim(...), explode(',', $parameters));

        return array_values(array_filter(
            $guards,
            static fn (string $guard): bool => $guard !== '' && $guard !== 'null',
        ));
    }
}
