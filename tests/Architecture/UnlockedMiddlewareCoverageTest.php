<?php

declare(strict_types=1);

use Simtabi\Laranail\AuthKit\Support\AuthKit;

/**
 * Every token-authenticated API route refuses a locked session, except the few a locked client
 * still needs. The exempt list is written out here, not read from the code it checks.
 */
trait UnlockedCoverageEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('laranail.authkit.passwordless.enabled', true);
    }
}

uses(UnlockedCoverageEnvironment::class);

it('puts every token-authenticated API route behind the unlocked middleware but the exempt few', function (): void {
    $exempt = [
        'laranail-auth-api.user.show',        // a locked client still reads who is signed in
        'laranail-auth-api.logout',           // and can always sign out
        'laranail-auth-api.user-lock.show',
        'laranail-auth-api.user-lock.store',
        'laranail-auth-api.user-lock.unlock',
        'laranail-auth-api.user-lock.code',   // the code that unlocks is asked for while locked
    ];

    $authenticated = [];
    $missing = [];

    foreach (app('router')->getRoutes()->getRoutes() as $route) {
        $name = (string) $route->getName();

        if (! str_starts_with($name, AuthKit::apiRouteNamePrefix()) || ! in_array(AuthKit::apiTokenMiddleware(), $route->gatherMiddleware(), true)) {
            continue;
        }

        $authenticated[] = $name;

        if (! in_array($name, $exempt, true) && ! in_array(AuthKit::unlockedMiddleware(), $route->gatherMiddleware(), true)) {
            $missing[] = $name;
        }
    }

    // A floor, so a renamed middleware that matches nothing cannot pass as full coverage.
    expect(count($authenticated))->toBeGreaterThanOrEqual(30)
        ->and(array_values(array_diff($exempt, $authenticated)))->toBe([])
        ->and($missing)->toBe([]);
});
