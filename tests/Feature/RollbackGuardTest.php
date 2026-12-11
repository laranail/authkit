<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Simtabi\Laranail\AuthKit\Support\RollbackGuard;

/**
 * `migrate:rollback` is one keystroke from `migrate`, and authkit's `down()` methods drop the columns
 * holding every enrolled two-factor secret and recovery code, the tables holding issued tokens and
 * passkeys, and -- in the base migrations -- the users table itself. The schema comes back on the
 * next migrate; the rows do not.
 */
beforeEach(function (): void {
    expect(Schema::hasTable('users'))->toBeTrue();
});

/** @return list<array{0: string, 1: object}> */
function guardedMigrations(): array
{
    $found = [];

    foreach ((array) glob(dirname(__DIR__, 2) . '/database/migrations/*/*.php') as $file) {
        $code = (string) file_get_contents((string) $file);

        if (str_contains($code, 'RollbackGuard::assertPermitted(')) {
            $found[] = [basename((string) $file), require $file];
        }
    }

    // Non-vacuity, and a ceiling: 7 of the 8 migrations destroy something on rollback. The eighth
    // is the two-factor upgrade, whose down() does nothing at all.
    expect($found)->toHaveCount(7);

    return $found;
}

it('refuses every destructive rollback outside the environments that rebuild their schema', function (): void {
    app()->detectEnvironment(static fn (): string => 'production');

    // The token migration's down() returns before the guard when Sanctum's own migration has run,
    // because then the table is Sanctum's to drop and this one destroys nothing. The suite's ledger
    // says it has, so point the ledger at an empty table of this test's own: every one of the seven
    // then reaches the point where it would destroy something, which is what is being asserted.
    config()->set('database.migrations', 'authkit_rollback_guard_ledger');
    app()->forgetInstance('migration.repository');
    app('migration.repository')->createRepository();

    foreach (guardedMigrations() as [$name, $migration]) {
        expect(static fn () => $migration->down())
            ->toThrow(RuntimeException::class, 'refuses to', $name . ' rolled back in production');
    }

    // The columns and tables the suite's own schema holds are still there: the refusal happens
    // before anything is dropped, which is the whole point of putting it on the first line.
    expect(Schema::hasColumns('users', ['two_factor_secret', 'two_factor_recovery_codes']))->toBeTrue()
        ->and(Schema::hasTable('personal_access_tokens'))->toBeTrue()
        ->and(Schema::hasTable('authkit_account_lockouts'))->toBeTrue()
        ->and(Schema::hasTable('passkeys'))->toBeTrue();
});

it('says what it refused, where, and how to allow it', function (): void {
    app()->detectEnvironment(static fn (): string => 'production');

    expect(static fn () => RollbackGuard::assertPermitted('drop the two-factor columns'))
        ->toThrow(RuntimeException::class, 'drop the two-factor columns')
        ->and(static fn () => RollbackGuard::assertPermitted('x'))->toThrow(RuntimeException::class, 'production')
        ->and(static fn () => RollbackGuard::assertPermitted('x'))->toThrow(RuntimeException::class, 'AUTHKIT_ROLLBACK_ALLOWED=true');
});

it('lets an operator who means it through, from configuration rather than the environment file', function (): void {
    app()->detectEnvironment(static fn (): string => 'production');

    // config(), not env(): `config:cache` is routine on exactly these servers, and env() reads null
    // once the configuration is cached, which would shut the escape hatch when it is needed.
    config()->set('laranail.authkit.rollback.allowed', true);

    expect(RollbackGuard::permitted())->toBeTrue();

    $table = 'authkit_rollback_allowed_users';
    config()->set('laranail.authkit.two_factor.table', $table);

    Schema::create($table, function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    $migration = require dirname(__DIR__, 2) . '/database/migrations/two-factor/2026_12_10_000000_add_two_factor_authentication_to_users_table.php';
    $migration->up();
    $migration->down();

    expect(Schema::hasColumn($table, 'two_factor_method'))->toBeFalse();

    Schema::dropIfExists($table);
});

it('allows a rollback in every environment that rebuilds its schema, this suite included', function (): void {
    // The suite itself rolls back on every run, so a guard that refused in `testing` would stop the
    // package being testable at all -- and `local` is where a developer rebuilds all day.
    expect(RollbackGuard::DEFAULT_ENVIRONMENTS)->toBe(['local', 'development', 'dev', 'testing']);

    foreach (RollbackGuard::DEFAULT_ENVIRONMENTS as $environment) {
        app()->detectEnvironment(static fn (): string => $environment);

        expect(RollbackGuard::permitted())->toBeTrue($environment . ' must be allowed to roll back');
    }

    app()->detectEnvironment(static fn (): string => 'staging');

    // The control: without a refusal somewhere, the loop above proves nothing.
    expect(RollbackGuard::permitted())->toBeFalse();
});
