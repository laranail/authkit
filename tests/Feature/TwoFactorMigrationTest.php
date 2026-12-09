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
