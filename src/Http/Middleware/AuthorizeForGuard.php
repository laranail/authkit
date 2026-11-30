<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Auth\AuthenticationException;
use Symfony\Component\HttpFoundation\Response;
use Illuminate\Contracts\Auth\Factory as AuthFactory;

/**
 * Authorize an ability against a named guard's user.
 *
 * Laravel already ships route authorization: `Illuminate\Auth\Middleware\Authorize`, reached as
 * `can:<ability>,<model>`. Use it. This middleware exists for the one case it cannot express.
 *
 * `can:` asks the Gate, and the Gate resolves its user from the **default** guard. In a
 * single-guard application that is always the right user. In a multi-guard one it is right only
 * because something earlier promoted the guard:
 * `Illuminate\Auth\Middleware\Authenticate::authenticate()` ends `return $this->auth->shouldUse($guard)`,
 * so `auth:admin` makes `admin` the default for the rest of the request. Drop that pairing — reorder
 * the stack, authorize a route that authenticates some other way, or simply write `can:` on its own
 * — and the ability is silently evaluated against whichever user the default guard resolves. It does
 * not error. It answers about the wrong person.
 *
 * This names the guard at the call site, so the check cannot drift with middleware order:
 *
 *     Route::patch('/admin/users/{user}', ...)
 *         ->middleware('laranail-authkit-can:admin,update,user');
 *
 * **A model argument is whatever `$request->route()` holds when this runs.** Two things have to
 * be true for that to be a model rather than the raw key, and the second surprises people:
 * `SubstituteBindings` must already have run — it does inside the `web` group — and the route's
 * own action must type-hint the parameter, because implicit binding resolves from the action's
 * signature. Measured 2026-11-30: with `Route::get('/things/{user}', fn () => ...)` the parameter
 * is still a `string` inside the handler even with `SubstituteBindings` on the route; add the
 * `User $user` hint and it is a model. An ability that takes no instance sidesteps all of this —
 * pass a fully-qualified class name and nothing needs binding.
 *
 * It fails closed: no user on *that* guard is an authentication failure, whatever another guard
 * holds. Both outcomes are the framework's own exceptions — `AuthenticationException` and
 * `AuthorizationException` — so a browser gets the redirect and an API client the JSON that the
 * application has already configured, and this class ships no response handling of its own.
 */
final class AuthorizeForGuard
{
    public function __construct(
        private AuthFactory $auth,
        private Gate $gate,
    ) {}

    /** @param string ...$models Route parameter names, or fully-qualified class names. */
    public function handle(Request $request, Closure $next, string $guard, string $ability, string ...$models): Response
    {
        $user = $this->auth->guard($guard)->user();

        if ($user === null) {
            // Naming the guard lets the application's own unauthenticated redirect differ per
            // guard, as it already can for `auth:<guard>`.
            throw new AuthenticationException(guards: [$guard]);
        }

        $this->gate->forUser($user)->authorize($ability, $this->arguments($request, $models));

        return $next($request);
    }

    /**
     * @param list<string> $models
     *
     * @return list<mixed>
     */
    private function arguments(Request $request, array $models): array
    {
        return array_map(function (string $model) use ($request): mixed {
            // A fully-qualified class name is passed through, which is how an ability that takes
            // no instance is authorized — creating a record, for one.
            if (str_contains($model, '\\')) {
                return trim($model);
            }

            return $request->route($model);
        }, $models);
    }
}
