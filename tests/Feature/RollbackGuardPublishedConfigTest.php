<?php

declare(strict_types=1);

use Simtabi\Laranail\AuthKit\Support\MigrationGuards;
use Simtabi\Laranail\Package\Tools\Database\GuardedOperation;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;

/**
 * An application that published `config/laranail/authkit.php` before `rollback.environments` existed has a
 * `rollback` block without it. Laravel's `mergeConfigFrom` is shallow -- the application's `rollback` array
 * replaces the package's whole -- so without a nested default the guard would read none and fall back to
 * laranail/package-tools' wider list (`ci`, `e2e`, `sandbox`, `ephemeral` ...), silently permitting a
 * rollback of authentication data in environments this package refuses. Nothing would say so.
 */
function reregisterAgainstPublishedConfig(array $published): void
{
    // What the application's own config file holds when the provider registers: the application's values,
    // with no package defaults under them yet.
    config()->set('laranail.authkit', $published);

    (new AuthKitServiceProvider(app()))->register();
}

it('keeps the narrow list for an application whose published rollback block predates it', function (): void {
    reregisterAgainstPublishedConfig(['rollback' => ['allowed' => false]]);

    expect(config('laranail.authkit.rollback.environments'))->toBe(['local', 'development', 'dev', 'testing']);

    app()->detectEnvironment(static fn (): string => 'ci');

    expect(MigrationGuards::forOperation(GuardedOperation::Rollback)->permitted())->toBeFalse();
});

it('lets the application\'s own list win over the package default', function (): void {
    reregisterAgainstPublishedConfig(['rollback' => ['allowed' => false, 'environments' => ['local', 'ci']]]);

    expect(config('laranail.authkit.rollback.environments'))->toBe(['local', 'ci']);

    app()->detectEnvironment(static fn (): string => 'ci');

    expect(MigrationGuards::forOperation(GuardedOperation::Rollback)->permitted())->toBeTrue();
});

it('keeps an application\'s own switch while filling in the list', function (): void {
    reregisterAgainstPublishedConfig(['rollback' => ['allowed' => true]]);

    expect(config('laranail.authkit.rollback.allowed'))->toBeTrue()
        ->and(config('laranail.authkit.rollback.environments'))->toBe(['local', 'development', 'dev', 'testing']);
});
