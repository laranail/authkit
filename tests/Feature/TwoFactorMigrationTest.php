<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;

it('adds and removes the two-factor fields on the configured user table', function (): void {
    $table = 'authkit_two_factor_migration_users';

    config()->set('laranail.authkit.two_factor.table', $table);

    Schema::create($table, function (Blueprint $table): void {
        $table->id();
    });

    $migration = require dirname(__DIR__, 2) . '/database/migrations/two-factor/2026_10_02_000000_add_two_factor_authentication_to_users_table.php';

    $migration->up();

    expect(Schema::hasColumns($table, [
        'two_factor_method',
        'two_factor_secret',
        'two_factor_recovery_codes',
        'two_factor_confirmed_at',
    ]))->toBeTrue();

    $migration->down();

    expect(Schema::hasColumns($table, [
        'two_factor_method',
        'two_factor_secret',
        'two_factor_recovery_codes',
        'two_factor_confirmed_at',
    ]))->toBeFalse();

    Schema::dropIfExists($table);
});

/**
 * G8. The legacy shape is built here on purpose: a fresh install gets a plain string from the
 * create migration, so the relax migration is a no-op against it and a test that drove it that way
 * would pass without ever meeting a constraint.
 */
function legacyTwoFactorTable(string $table): void
{
    Schema::create($table, function (Blueprint $blueprint): void {
        $blueprint->id();
        $blueprint->enum('two_factor_method', ['none', 'totp'])->default('none');
    });

    // Non-vacuity: a driver this package does not support, or a missing column, must fail here
    // rather than let every expectation below pass trivially.
    expect(DB::connection()->getDriverName())->toBeIn(['sqlite', 'mysql', 'mariadb', 'pgsql'])
        ->and(Schema::hasColumn($table, 'two_factor_method'))->toBeTrue();

    config()->set('laranail.authkit.two_factor.table', $table);
}

function relaxTwoFactorMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/two-factor/2026_12_09_000000_relax_two_factor_method_column_on_users_table.php';
}

/**
 * Run a statement that is expected to fail, inside a savepoint, and say whether it did.
 *
 * **On PostgreSQL a failed statement aborts the whole transaction**, so every query after it in the
 * same test answers `SQLSTATE[25P02]: current transaction is aborted` -- including the assertions
 * that were the point of the test. MySQL and SQLite tolerate it, which is why a plain
 * `expect(...)->toThrow(QueryException::class)` passed on three of the four drivers and failed only
 * on the fourth, in CI, after the branch was pushed.
 *
 * A nested `DB::transaction()` is a SAVEPOINT, so the rollback undoes the failed statement and
 * leaves the surrounding transaction usable. This is the "an expected-to-fail statement runs in a
 * savepoint" rule, and this file is why it exists.
 */
function statementFails(callable $statement): bool
{
    try {
        DB::transaction($statement);

        return false;
    } catch (Illuminate\Database\QueryException) {
        return true;
    }
}

it('relaxes a legacy enum column so a method added later can be stored', function (): void {
    $table = 'authkit_relax_migration_users';
    legacyTwoFactorTable($table);

    // The constraint is real before the migration, whichever mechanism this driver used for it.
    expect(statementFails(fn () => DB::table($table)->insert(['two_factor_method' => 'email'])))->toBeTrue();

    relaxTwoFactorMigration()->up();

    DB::table($table)->insert(['two_factor_method' => 'email']);

    expect(DB::table($table)->where('two_factor_method', 'email')->count())->toBe(1)
        ->and(DB::table($table)->where('two_factor_method', 'email')->value('two_factor_method'))->toBe('email');

    Schema::dropIfExists($table);
});

it('is a no-op against a column that is already a string', function (): void {
    $table = 'authkit_relax_idempotent_users';

    Schema::create($table, function (Blueprint $blueprint): void {
        $blueprint->id();
        $blueprint->string('two_factor_method', 20)->default('none');
    });

    config()->set('laranail.authkit.two_factor.table', $table);

    $migration = relaxTwoFactorMigration();
    $migration->up();
    $migration->up();

    DB::table($table)->insert(['two_factor_method' => 'email']);

    expect(DB::table($table)->count())->toBe(1);

    Schema::dropIfExists($table);
});

it('restores the constraint on rollback', function (): void {
    $table = 'authkit_relax_rollback_users';
    legacyTwoFactorTable($table);

    $migration = relaxTwoFactorMigration();
    $migration->up();
    DB::table($table)->insert(['two_factor_method' => 'totp']);

    $migration->down();

    expect(statementFails(fn () => DB::table($table)->insert(['two_factor_method' => 'email'])))->toBeTrue()
        // Reachable only because the failure above was contained: this very assertion is what
        // answered 25P02 on PostgreSQL before the savepoint went in.
        ->and(DB::table($table)->where('two_factor_method', 'totp')->count())->toBe(1);

    Schema::dropIfExists($table);
});

it('refuses to roll back while a row holds a method the enum cannot store', function (): void {
    $table = 'authkit_relax_refusal_users';
    legacyTwoFactorTable($table);

    $migration = relaxTwoFactorMigration();
    $migration->up();
    DB::table($table)->insert(['two_factor_method' => 'email']);

    // Truncating the column would silently disable a factor the account had enrolled.
    expect(fn () => $migration->down())->toThrow(RuntimeException::class, '1 row(s) hold another method');

    expect(DB::table($table)->where('two_factor_method', 'email')->count())->toBe(1);

    Schema::dropIfExists($table);
});
