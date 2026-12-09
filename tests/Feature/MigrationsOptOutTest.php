<?php

declare(strict_types=1);

use Illuminate\Contracts\Config\Repository;

/** Set before the provider boots, the way an application's own config file would be. */
trait RunsNoAuthKitMigrations
{
    protected function defineEnvironment($app): void
    {
        $app->make(Repository::class)->set('laranail.authkit.run_migrations', false);
    }
}

uses(RunsNoAuthKitMigrations::class);

it('hands the migrator none of its directories when told not to', function (): void {
    $root = realpath(dirname(__DIR__, 2) . '/database/migrations');
    $paths = app('migrator')->paths();

    // Non-vacuity: the migrator is resolved and holds the harness's own paths.
    expect($paths)->not->toBeEmpty()
        ->and(array_filter($paths, static fn (string $path): bool => str_starts_with((string) realpath($path), $root)))->toBeEmpty();
});
