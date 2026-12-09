<?php

declare(strict_types=1);

use Illuminate\Support\Str;
use Illuminate\Support\Facades\Route;

/**
 * Every throttle this package puts on a route must have a key of its own.
 *
 * A bare `throttle:10,1` does not limit the route it is written on. For a guest,
 * `ThrottleRequests::resolveRequestSignature()` is `sha1($route->getDomain() . '|' . $request->ip())`
 * -- it contains neither the route nor the limit -- and for an authenticated request it is the user
 * identifier alone. So a route's own throttle shares one counter with the `api` group's
 * `throttle:api`, every other route in the group shares it too, and each request spends a hit of
 * each. The effective limit is lower than the number written, and it is consumed by traffic to
 * unrelated endpoints.
 *
 * Two forms are acceptable: a named limiter (`throttle:authkit-passwordless`), whose `by()` sets the
 * key explicitly, or the third argument to `ThrottleRequests::handle()`, which is a key prefix --
 * the limit, then a key naming the route, then a trailing colon. What is not acceptable is
 * `throttle:<n>,<m>` with nothing after it.
 *
 * (The prefix form is spelled out in prose rather than quoted here: written as a literal it reads to
 * a secret scanner as a key-and-value pair, and `routes/api.php` is where the real ones live.)
 */
function authKitThrottles(): array
{
    $found = [];

    foreach (Route::getRoutes() as $route) {
        $name = (string) $route->getName();

        if (! Str::startsWith($name, config('laranail.authkit.api.route_name_prefix', 'laranail-auth-api.'))) {
            continue;
        }

        foreach ($route->gatherMiddleware() as $middleware) {
            if (! is_string($middleware) || ! Str::startsWith($middleware, 'throttle:')) {
                continue;
            }

            // Skip whatever the group itself declares. `api.middleware` defaults to
            // `['api', 'throttle:60,1']`, and that throttle is the host application's global API
            // limit: it is meant to be shared across every route in the group, so it is not this
            // package's to key. Derived from the config rather than hardcoded, so changing the
            // group's middleware moves the exclusion with it -- a literal `throttle:api` here
            // matched nothing, because the default is the expanded form.
            if (in_array($middleware, Simtabi\Laranail\AuthKit\Support\AuthKit::apiMiddleware(), true)) {
                continue;
            }

            $found[] = ['route' => $name, 'middleware' => $middleware];
        }
    }

    return $found;
}

it('gives every throttle a key of its own', function (): void {
    $throttles = authKitThrottles();

    // Non-vacuity: a route-name prefix that stopped matching, or an API disabled in this
    // environment, would otherwise report a clean sweep over nothing at all.
    expect($throttles)->not->toBeEmpty()
        ->and(count($throttles))->toBeGreaterThanOrEqual(10);

    foreach ($throttles as $throttle) {
        $arguments = explode(',', Str::after($throttle['middleware'], 'throttle:'));

        // A named limiter is one argument that is not a number.
        if (count($arguments) === 1 && ! is_numeric($arguments[0])) {
            continue;
        }

        expect($arguments)->toHaveCount(
            3,
            sprintf(
                'Route [%s] carries [%s]: a bare throttle shares the api group\'s counter and does '
                . 'not limit this route. Add a key prefix, e.g. throttle:%s,%s,authkit-<route>:',
                $throttle['route'],
                $throttle['middleware'],
                $arguments[0] ?? 'n',
                $arguments[1] ?? '1',
            ),
        )->and($arguments[2])->not->toBe('');
    }
});

/**
 * Keys shared on purpose, each with its reason and the measurement behind it.
 *
 * An entry is a ceiling, not a licence: it names the exact routes allowed to share, so a third
 * route joining the key fails instead of being quietly covered.
 */
const DECLARED_KEY_SHARES = [
    // Measured 2026-12-09: `UpdateProfileInformationRequest` accepts `email`, so profile update can
    // change the address that the email-change routes govern. Separate counters would let a caller
    // spend the budget twice for one capability.
    'authkit-email-change:' => [
        'laranail-auth-api.user-email-change',
        'laranail-auth-api.user-profile-information',
    ],
];

it('never reuses a throttle key between routes', function (): void {
    $keys = [];

    foreach (authKitThrottles() as $throttle) {
        $arguments = explode(',', Str::after($throttle['middleware'], 'throttle:'));
        $key = count($arguments) === 3 ? $arguments[2] : $arguments[0];

        // A route group legitimately shares one key across its own routes, so the pair is what
        // must be unique, not the key: two *different* concerns sharing a key is the defect.
        $keys[$key][] = $throttle['route'];
    }

    expect($keys)->not->toBeEmpty();

    foreach ($keys as $key => $routes) {
        $distinct = array_values(array_unique($routes));

        // Shared within one group is fine; shared across two unrelated prefixes is not.
        $stems = array_values(array_unique(array_map(
            static fn (string $route): string => Str::beforeLast($route, '.'),
            $distinct,
        )));

        sort($stems);

        $declared = DECLARED_KEY_SHARES[$key] ?? null;

        if ($declared !== null) {
            $allowed = $declared;
            sort($allowed);

            // Exactly the declared set: a route added to a shared key still has to be a decision.
            expect($stems)->toBe(
                $allowed,
                sprintf('Throttle key [%s] is shared by routes it does not declare: %s', $key, implode(', ', $distinct)),
            );

            continue;
        }

        expect($stems)->toHaveCount(
            1,
            sprintf('Throttle key [%s] is shared by unrelated routes: %s', $key, implode(', ', $distinct)),
        );
    }
});
