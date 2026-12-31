<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\GuardSignOut;
use Simtabi\Laranail\AuthKit\Support\SessionGuards;
use Simtabi\Laranail\AuthKit\Support\SessionLifetime;
use Symfony\Component\HttpFoundation\Response;

/**
 * Signs out a guard whose sign-in is past `sessions.absolute_lifetime_minutes`, on any page.
 *
 * On the `web` group ahead of the route's `auth`, which then refuses the request and sends it to
 * that guard's sign-in page. Deliberately not an `AuthenticatesSessions`: Laravel sorts those
 * after `auth`.
 */
final readonly class EndOverAgeSessions
{
    public function __construct(
        private SessionGuards $guards,
        private SessionLifetime $lifetime,
        private GuardSignOut $signOut,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if ($request->hasSession() && ! $this->checksLifetimeItself($request)) {
            foreach ($this->guards->all() as $name => $guard) {
                // A full sign-out, or the remember cookie starts the clock again.
                if ($guard->user() !== null && $this->lifetime->ended($request->session(), $name)) {
                    ($this->signOut)($request->session(), $name, $guard);
                }
            }
        }

        return $next($request);
    }

    /** Whether the route has the session lock, which ends an over-age session itself and says why. */
    private function checksLifetimeItself(Request $request): bool
    {
        $route = $request->route();

        if (! $route instanceof Route) {
            return false;
        }

        foreach ($route->gatherMiddleware() as $middleware) {
            if (is_string($middleware) && ($middleware === AuthKit::unlockedMiddleware() || str_ends_with($middleware, '\\RequireUnlockedSession'))) {
                return true;
            }
        }

        return false;
    }
}
