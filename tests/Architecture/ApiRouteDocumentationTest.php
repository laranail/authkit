<?php

declare(strict_types=1);

use Illuminate\Routing\Route;
use Simtabi\Laranail\AuthKit\Support\AuthKit;

/**
 * Every API route is documented, and every documented API route exists.
 *
 * The docs name an endpoint as a code span, `METHOD /api/auth/path`, with route parameters in
 * braces. This compares that set with the router's in both directions, with every switchable
 * feature turned on so a conditional route cannot hide from it.
 */
trait EveryApiRouteEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('laranail.authkit.passwordless.enabled', true);
        $app['config']->set('laranail.authkit.tokens.driver', 'sanctum');
    }
}

uses(EveryApiRouteEnvironment::class);

/** `POST /api/auth/user/tokens/{}`: parameter names differ between docs and routes, so drop them. */
function normalisedEndpoint(string $method, string $uri): string
{
    // A query string is an example of how to call it, not part of the route.
    $path = strtok(ltrim($uri, '/'), '?');

    return $method . ' /' . preg_replace('/\{[^}]+\}/', '{}', (string) $path);
}

/** @return list<string> */
function registeredApiEndpoints(): array
{
    $endpoints = [];

    foreach (app('router')->getRoutes()->getRoutes() as $route) {
        /** @var Route $route */
        if (! str_starts_with((string) $route->getName(), AuthKit::apiRouteNamePrefix())) {
            continue;
        }

        foreach (array_diff($route->methods(), ['HEAD']) as $method) {
            $endpoints[] = normalisedEndpoint($method, $route->uri());
        }
    }

    sort($endpoints);

    return array_values(array_unique($endpoints));
}

/** @return list<string> */
function documentedApiEndpoints(): array
{
    $files = glob(dirname(__DIR__, 2) . '/docs/*.md') ?: [];
    expect(count($files))->toBeGreaterThanOrEqual(36);

    $prefix = preg_quote('/' . trim(AuthKit::apiPrefix(), '/'), '#');
    $endpoints = [];

    foreach ($files as $file) {
        preg_match_all('#`(GET|POST|PUT|PATCH|DELETE) (' . $prefix . '[^`\s]*)`#', (string) file_get_contents($file), $matches, PREG_SET_ORDER);

        foreach ($matches as [, $method, $uri]) {
            $endpoints[] = normalisedEndpoint($method, $uri);
        }
    }

    sort($endpoints);

    return array_values(array_unique($endpoints));
}

it('documents every API route', function (): void {
    $registered = registeredApiEndpoints();

    // A floor, so a prefix or name change that empties the list cannot pass as "nothing missing".
    expect(count($registered))->toBeGreaterThanOrEqual(39)
        ->and(array_values(array_diff($registered, documentedApiEndpoints())))->toBe([]);
});

it('documents no API route that does not exist', function (): void {
    $documented = documentedApiEndpoints();

    expect(count($documented))->toBeGreaterThanOrEqual(39)
        ->and(array_values(array_diff($documented, registeredApiEndpoints())))->toBe([]);
});
