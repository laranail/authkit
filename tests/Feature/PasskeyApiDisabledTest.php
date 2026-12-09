<?php

declare(strict_types=1);

trait PasskeyApiDisabledEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.fortify.features', ['reset-passwords']);
    }
}

uses(PasskeyApiDisabledEnvironment::class);

it('registers no passkey API route when the passkeys feature is off', function (): void {
    $names = collect(app('router')->getRoutes()->getRoutesByName())->keys();

    // The API's own names only. Fortify's browser routes register before Testbench applies this
    // environment, so they would be here whatever the feature list said.
    $api = $names->filter(static fn (string $name): bool => str_starts_with($name, 'laranail-auth-api.'));

    expect($api)->not->toBeEmpty()
        ->and($api->filter(static fn (string $name): bool => str_contains($name, 'passkey'))->values()->all())->toBe([])
        ->and(app('router')->has('laranail-auth-api.login'))->toBeTrue();

    $this->postJson('api/auth/passkeys/login/options')->assertNotFound();
});
