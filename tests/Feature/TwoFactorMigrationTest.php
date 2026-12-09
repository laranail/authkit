<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;

// The provider loads the two-factor migration, so the lazy refresh runs it against whatever
// `two_factor.table` names when the database is first touched. Each test below points that key at
// a table it has not created yet, so touch the database first and let the refresh finish on the
// default `users` table.
beforeEach(function (): void {
    expect(Schema::hasTable('users'))->toBeTrue();
});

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

function twoFactorMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/two-factor/2026_10_02_000000_add_two_factor_authentication_to_users_table.php';
}

/** Record Fortify's own migration as having run, the way the migrator would. */
function recordFortifyMigration(): void
{
    if (! Schema::hasTable('migrations')) {
        Schema::create('migrations', function (Blueprint $blueprint): void {
            $blueprint->id();
            $blueprint->string('migration');
            $blueprint->integer('batch');
        });
    }

    DB::table('migrations')->insert([
        'migration' => '2014_10_12_200000_add_two_factor_columns_to_users_table',
        'batch'     => 1,
    ]);
}

/**
 * Forget Fortify's migration, representing an application that never published it.
 *
 * The testbench harness runs Fortify's own migration, so `migrations` records it on every leg --
 * which is correct, and makes "Fortify did not run" unreachable without removing the row.
 */
function forgetFortifyMigration(): void
{
    if (Schema::hasTable('migrations')) {
        DB::table('migrations')
            ->where('migration', 'like', '%add_two_factor_columns_to_users_table')
            ->delete();
    }
}

/** The three columns Fortify's migration adds, as it adds them. */
function fortifyTwoFactorColumns(string $table): void
{
    Schema::table($table, function (Blueprint $blueprint): void {
        $blueprint->text('two_factor_secret')->nullable();
        $blueprint->text('two_factor_recovery_codes')->nullable();
        $blueprint->timestamp('two_factor_confirmed_at')->nullable();
    });
}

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
 * Run a statement that is expected to fail, and say whether it did, leaving the connection usable.
 *
 * Exactly one driver needs help here, and it is the one whose two behaviours combine:
 *
 * - **PostgreSQL** has transactional DDL, so the `Schema::create` above leaves the test's
 *   transaction open -- and a failed statement then aborts that whole transaction, so every query
 *   after it answers `SQLSTATE[25P02]: current transaction is aborted`, including the assertions
 *   that were the point of the test. A `SAVEPOINT` to roll back to is what clears that state.
 * - **MySQL and MariaDB** implicitly commit on DDL, so by this point the transaction Laravel still
 *   counts is already closed on the server. Issuing a savepoint there writes it into autocommit,
 *   where it is discarded at once, and the rollback then fails with
 *   `SQLSTATE[42000]: 1305 SAVEPOINT trans2 does not exist`. They need no savepoint, because a
 *   failed statement does not poison anything.
 * - **SQLite** has transactional DDL and does not abort the transaction on a failed statement, so
 *   it needs nothing either.
 *
 * `DB::transactionLevel()` cannot make this decision on its own: after MySQL's implicit commit it
 * still reports the transaction Laravel opened, so it reads the same on the driver that needs a
 * savepoint and the driver that must not have one. The driver name is the discriminator, and the
 * level is checked only so a savepoint is never issued outside a transaction block.
 *
 * Both halves were learned from CI, one run apart: a plain `expect(...)->toThrow()` failed on
 * PostgreSQL alone, and the savepoint that fixed it failed on MySQL and MariaDB alone.
 */
function expectedFailureNeedsSavepoint(string $driver, int $transactionLevel): bool
{
    return $driver === 'pgsql' && $transactionLevel > 0;
}

function statementFails(callable $statement): bool
{
    $connection = DB::connection();
    $savepoint = expectedFailureNeedsSavepoint(
        $connection->getDriverName(),
        $connection->transactionLevel(),
    );

    if ($savepoint) {
        $connection->statement('SAVEPOINT authkit_expected_failure');
    }

    try {
        $statement();

        return false;
    } catch (Illuminate\Database\QueryException) {
        if ($savepoint) {
            $connection->statement('ROLLBACK TO SAVEPOINT authkit_expected_failure');
        }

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

it('needs a savepoint on PostgreSQL alone, whatever driver this leg runs', function (): void {
    // The decision, not the driver this leg happens to run. CI disproved it twice -- once for
    // omitting the savepoint PostgreSQL needs, once for issuing one MySQL cannot hold -- and
    // neither run could have been predicted from the leg that was green.
    expect(expectedFailureNeedsSavepoint('pgsql', 1))->toBeTrue()
        ->and(expectedFailureNeedsSavepoint('mysql', 1))->toBeFalse()
        ->and(expectedFailureNeedsSavepoint('mariadb', 1))->toBeFalse()
        ->and(expectedFailureNeedsSavepoint('sqlite', 1))->toBeFalse()
        // Never outside a transaction block: PostgreSQL rejects a bare SAVEPOINT.
        ->and(expectedFailureNeedsSavepoint('pgsql', 0))->toBeFalse();
});

it('issues no savepoint on a driver that must not hold one', function (): void {
    $driver = DB::connection()->getDriverName();

    $table = 'authkit_savepoint_probe_users';
    legacyTwoFactorTable($table);

    // Start listening only now. Collecting from the top of the test catches the savepoints that
    // LazilyRefreshDatabase's own migration run emits, which have nothing to do with this helper --
    // and which are invisible when an earlier test in the process already migrated, so the guard
    // passed or failed depending on what ran before it.
    $queries = [];
    DB::listen(function ($query) use (&$queries): void {
        $queries[] = $query->sql;
    });

    expect(statementFails(fn () => DB::table($table)->insert(['two_factor_method' => 'email'])))->toBeTrue();

    $savepoints = array_values(array_filter(
        $queries,
        static fn (string $sql): bool => str_contains(strtoupper($sql), 'SAVEPOINT'),
    ));

    // Non-vacuity, and it cannot be the insert: `Connection::run()` calls `logQuery` only after the
    // statement succeeds, so a query that throws never reaches a listener at all. The first draft
    // of this guard asserted the log held the failed insert and failed on every driver, which is
    // the only reason the hole was visible. A query that succeeds is the evidence the log is live.
    DB::table($table)->count();

    expect($queries)->not->toBeEmpty();

    $driver === 'pgsql'
        ? expect($savepoints)->toHaveCount(2)
        : expect($savepoints)->toBeEmpty();

    Schema::dropIfExists($table);
});

it('runs on a table that already carries Fortify\'s two-factor columns', function (): void {
    $table = 'authkit_fortify_coexist_users';
    config()->set('laranail.authkit.two_factor.table', $table);

    Schema::create($table, function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    // Fortify's migration first, as it is in any application using laravel/fortify.
    fortifyTwoFactorColumns($table);

    // Non-vacuity: three of the four columns must already be present, or this asserts nothing --
    // and the duplicate-column failure this guards could not occur.
    expect(Schema::hasColumns($table, [
        'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at',
    ]))->toBeTrue()
        ->and(Schema::hasColumn($table, 'two_factor_method'))->toBeFalse();

    twoFactorMigration()->up();

    expect(Schema::hasColumns($table, [
        'two_factor_method', 'two_factor_secret', 'two_factor_recovery_codes',
        'two_factor_confirmed_at',
    ]))->toBeTrue();

    Schema::dropIfExists($table);
});

it('leaves Fortify\'s columns alone on rollback where Fortify\'s migration ran', function (): void {
    $table = 'authkit_fortify_rollback_users';
    config()->set('laranail.authkit.two_factor.table', $table);

    Schema::create($table, function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    fortifyTwoFactorColumns($table);
    recordFortifyMigration();

    $migration = twoFactorMigration();
    $migration->up();
    $migration->down();

    // Ours goes; Fortify's three stay, because its own down() owns them and the secrets in them.
    expect(Schema::hasColumn($table, 'two_factor_method'))->toBeFalse()
        ->and(Schema::hasColumns($table, [
            'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at',
        ]))->toBeTrue();

    Schema::dropIfExists($table);
});

it('drops all four on rollback where Fortify\'s migration did not run', function (): void {
    $table = 'authkit_no_fortify_rollback_users';
    config()->set('laranail.authkit.two_factor.table', $table);

    Schema::create($table, function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    // No fortifyTwoFactorColumns(): up() creates all four, so down() must take all four rather
    // than leak three. The harness records Fortify's migration on every leg, so representing an
    // application that never published it means removing that row.
    forgetFortifyMigration();

    // Non-vacuity: the row really is gone, or this test is the previous one under another name.
    expect(DB::table('migrations')->where('migration', 'like', '%add_two_factor_columns_to_users_table')->exists())
        ->toBeFalse();
    $migration = twoFactorMigration();
    $migration->up();

    expect(Schema::hasColumns($table, [
        'two_factor_method', 'two_factor_secret', 'two_factor_recovery_codes',
        'two_factor_confirmed_at',
    ]))->toBeTrue();

    $migration->down();

    expect(Schema::hasColumn($table, 'two_factor_method'))->toBeFalse()
        ->and(Schema::hasColumn($table, 'two_factor_secret'))->toBeFalse()
        ->and(Schema::hasColumn($table, 'two_factor_recovery_codes'))->toBeFalse()
        ->and(Schema::hasColumn($table, 'two_factor_confirmed_at'))->toBeFalse();

    Schema::dropIfExists($table);
});
