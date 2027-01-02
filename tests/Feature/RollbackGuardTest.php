<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Events\MigrationStarted;
use Simtabi\Laranail\AuthKit\Support\RollbackGuard;
use Simtabi\Laranail\AuthKit\Support\MigrationGuards;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;
use Simtabi\Laranail\Package\Tools\Database\GuardedOperation;
use Simtabi\Laranail\Package\Tools\Exceptions\MigrationRefused;

/**
 * `migrate:rollback` is one keystroke from `migrate`, and authkit's `down()` methods drop the columns
 * holding every enrolled two-factor secret and recovery code, the tables holding issued tokens and
 * passkeys, and -- in the base migrations -- the users table itself. The schema comes back on the
 * next migrate; the rows do not.
 *
 * The refusal is a `MigrationStarted` listener (laranail/package-tools' `GuardMigrations`) rather than a
 * call inside each `down()`, so these tests drive the real event, and one drives the real migrator.
 */
beforeEach(function (): void {
    expect(Schema::hasTable('users'))->toBeTrue();
});

/** @return list<array{0: string, 1: object}> */
function destructiveMigrations(): array
{
    $found = [];

    foreach ((array) glob(dirname(__DIR__, 2) . '/database/migrations/*/*.php') as $file) {
        $migration = require $file;

        if ((new ReflectionClass($migration))->getAttributes(Destructive::class) !== []) {
            $found[] = [basename((string) $file, '.php'), $migration];
        }
    }

    // Non-vacuity, and a ceiling: 9 of the 10 migrations destroy something on rollback. The eighth
    // is the two-factor upgrade, whose down() does nothing at all.
    expect($found)->toHaveCount(9);

    return $found;
}

it('refuses every destructive rollback outside the environments that rebuild their schema', function (): void {
    app()->detectEnvironment(static fn (): string => 'production');

    foreach (destructiveMigrations() as [$name, $migration]) {
        expect(static fn () => event(new MigrationStarted($migration, 'down', $name)))
            ->toThrow(MigrationRefused::class, 'refuses to', $name . ' rolled back in production');
    }
});

it('names what each refusal puts at stake, in words that exist', function (): void {
    app()->detectEnvironment(static fn (): string => 'production');

    foreach (destructiveMigrations() as [$name, $migration]) {
        $key = (new ReflectionClass($migration))->getAttributes(Destructive::class)[0]->newInstance()->consequence;
        $text = trans((string) $key);

        // An unresolvable key comes back as itself, so a typo reads as an odd sentence rather than vanishing.
        expect($text)->not->toBe($key, $name . ' names a consequence that does not resolve');

        try {
            event(new MigrationStarted($migration, 'down', $name));
            $message = '';
        } catch (MigrationRefused $refused) {
            $message = $refused->getMessage();
        }

        expect($message)->toContain($text);
    }
});

it('is wired into the real migrator, so a rollback is refused before down() runs', function (): void {
    // The listener is registered by the provider. A test that only dispatches the event would still pass
    // with that registration deleted, and then nothing would guard a real `migrate:rollback`.
    $name = '2026_12_10_000000_add_two_factor_authentication_to_users_table';
    $path = dirname(__DIR__, 2) . '/database/migrations/two-factor';

    $repository = app('migration.repository');
    $batch = $repository->getNextBatchNumber();
    $repository->log($name, $batch);

    app()->detectEnvironment(static fn (): string => 'production');

    try {
        expect(static fn () => app('migrator')->rollback([$path]))->toThrow(MigrationRefused::class, 'laranail/authkit refuses to');

        // Refused, so the ledger still says it ran: nothing was rolled back.
        expect(DB::table('migrations')->where('migration', $name)->where('batch', $batch)->exists())->toBeTrue();
    } finally {
        DB::table('migrations')->where('migration', $name)->where('batch', $batch)->delete();
    }
});

it('says what it refused, where, and how to allow it', function (): void {
    app()->detectEnvironment(static fn (): string => 'production');

    $refusal = static fn () => MigrationGuards::forOperation(GuardedOperation::Rollback)
        ->check('drop the two-factor columns');

    expect($refusal)
        ->toThrow(MigrationRefused::class, 'laranail/authkit refuses to drop the two-factor columns')
        ->and($refusal)->toThrow(RuntimeException::class, '"production"')
        ->and($refusal)->toThrow(RuntimeException::class, 'AUTHKIT_ROLLBACK_ALLOWED=true')
        ->and($refusal)->toThrow(RuntimeException::class, 'local/development/dev/testing');
});

it('lets an operator who means it through, from configuration rather than the environment file', function (): void {
    app()->detectEnvironment(static fn (): string => 'production');

    // config(), not env(): `config:cache` is routine on exactly these servers, and env() reads null
    // once the configuration is cached, which would shut the escape hatch when it is needed.
    config()->set('laranail.authkit.rollback.allowed', true);

    expect(MigrationGuards::forOperation(GuardedOperation::Rollback)->permitted())->toBeTrue();

    foreach (destructiveMigrations() as [$name, $migration]) {
        event(new MigrationStarted($migration, 'down', $name));
    }

    expect(true)->toBeTrue();
});

it('allows a rollback in every environment that rebuilds its schema, this suite included', function (): void {
    // The suite itself rolls back on every run, so a guard that refused in `testing` would stop the
    // package being testable at all -- and `local` is where a developer rebuilds all day.
    expect(config('laranail.authkit.rollback.environments'))->toBe(['local', 'development', 'dev', 'testing']);

    foreach (config('laranail.authkit.rollback.environments') as $environment) {
        app()->detectEnvironment(static fn (): string => $environment);

        expect(MigrationGuards::forOperation(GuardedOperation::Rollback)->permitted())
            ->toBeTrue($environment . ' must be allowed to roll back');
    }
});

it('does not borrow package-tools\' wider list of environments', function (): void {
    // laranail/package-tools permits `ci`, `e2e`, `sandbox`, `scratch`, `ephemeral` and more by default.
    // This package's rows are accounts and credentials, so those stay refused unless the application
    // adds them to `laranail.authkit.rollback.environments` itself.
    foreach (['ci', 'e2e', 'dusk', 'sandbox', 'scratch', 'ephemeral', 'playground', 'localhost', 'test', 'staging', 'production'] as $environment) {
        app()->detectEnvironment(static fn (): string => $environment);

        expect(MigrationGuards::forOperation(GuardedOperation::Rollback)->permitted())
            ->toBeFalse($environment . ' must be refused');
    }
});

it('honours an environment the application adds', function (): void {
    config()->set('laranail.authkit.rollback.environments', ['local', 'ci']);
    app()->detectEnvironment(static fn (): string => 'ci');

    expect(MigrationGuards::forOperation(GuardedOperation::Rollback)->permitted())->toBeTrue();
});

it('has no Support\\RollbackGuard any more, and nothing in the package names it', function (): void {
    // Removed on the owner's instruction, not left deprecated. The listener and `#[Destructive]` are the
    // one way a rollback is refused, and a second class beside them is a second place the switch and the
    // environments could drift. A migration an application published before this release that still
    // calls it stops at "class not found" in down(), which refuses the rollback rather than allowing it.
    $files = glob(dirname(__DIR__, 2) . '/src/{,*/,*/*/}*.php', GLOB_BRACE) ?: [];

    expect(count($files))->toBeGreaterThan(200)
        ->and(class_exists(RollbackGuard::class))->toBeFalse();

    $naming = array_filter($files, static fn (string $file): bool => str_contains((string) file_get_contents($file), 'RollbackGuard'));

    expect(array_map('basename', $naming))->toBe([]);
});

it('also refuses the rollback of a migration whose down() does nothing', function (): void {
    // The listener guards by where a migration lives, before down() runs, so the two-factor upgrade
    // (an empty down()) is refused in production like the rest. The old per-migration call let that one
    // through. Stricter, not looser, and named in the changelog rather than left to be discovered.
    app()->detectEnvironment(static fn (): string => 'production');

    $file = dirname(__DIR__, 2) . '/database/migrations/two-factor-upgrade/2026_12_11_000200_relax_two_factor_method_column_on_users_table.php';

    expect(is_file($file))->toBeTrue();

    $migration = require $file;

    expect((new ReflectionClass($migration))->getAttributes(Destructive::class))->toBe([])
        ->and(static fn () => event(new MigrationStarted($migration, 'down', basename($file, '.php'))))
        ->toThrow(MigrationRefused::class);
});
