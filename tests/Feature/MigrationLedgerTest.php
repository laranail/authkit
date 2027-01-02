<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;

/**
 * Two migrations decide what their `down()` may destroy by asking which migrations have run, and
 * both failures of that read cost data: the two-factor one drops Fortify's three columns with every
 * enrolled secret in them, and the token one drops a table holding Sanctum's tokens.
 *
 * So each is tested in both directions, and the discriminating case points the ledger somewhere the
 * old implementation could not see: it queried a table it named itself, `migrations`, on the default
 * connection, which answers "nothing has run" for any application that configured either.
 */

// The provider loads the two-factor migration, and LazilyRefreshDatabase rebuilds the schema on the
// first touch of the database -- which would drop a table a test had just created. So touch it here
// and let the refresh finish before any test creates anything, as TwoFactorMigrationTest does.
beforeEach(function (): void {
    expect(Schema::hasTable('users'))->toBeTrue();
});

/** Point the framework's ledger at a table of this test's own, holding exactly $ran. */
function authKitLedger(string $table, array $ran = []): void
{
    config()->set('database.migrations', $table);

    // The binding reads the table name once, when it is first resolved.
    app()->forgetInstance('migration.repository');

    $repository = app('migration.repository');
    $repository->createRepository();

    foreach ($ran as $name) {
        $repository->log($name, 1);
    }

    expect($repository->repositoryExists())->toBeTrue()
        ->and($repository->getRan())->toHaveCount(count($ran));
}

function authKitTwoFactorMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/two-factor/2026_12_10_000000_add_two_factor_authentication_to_users_table.php';
}

function authKitTokensMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/tokens/2026_12_09_000100_create_sanctum_personal_access_tokens_table.php';
}

/** A table for the two-factor migration to work on, with the four columns already added. */
function authKitTwoFactorTable(string $table): object
{
    config()->set('laranail.authkit.two_factor.table', $table);

    Schema::create($table, function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    $migration = authKitTwoFactorMigration();
    $migration->up();

    expect(Schema::hasColumns($table, [
        'two_factor_method', 'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at',
    ]))->toBeTrue();

    return $migration;
}

it('keeps Fortify\'s columns on rollback when the ledger in use says Fortify\'s migration ran', function (): void {
    $table = 'authkit_ledger_users_kept';
    $migration = authKitTwoFactorTable($table);

    // The real discriminator: the two ledgers disagree, and only the configured one knows.
    DB::table('migrations')->where('migration', 'like', '%two_factor%')->delete();
    authKitLedger('authkit_scratch_ledger', ['2014_10_12_200000_add_two_factor_columns_to_users_table']);

    $migration->down();

    expect(Schema::hasColumns($table, ['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at']))->toBeTrue()
        ->and(Schema::hasColumn($table, 'two_factor_method'))->toBeFalse();
});

it('drops all four on rollback when nothing in the ledger ran Fortify\'s migration', function (): void {
    $table = 'authkit_ledger_users_dropped';
    $migration = authKitTwoFactorTable($table);

    // The control for the case above. Reading a table named `migrations` here would find the
    // suite's own ledger, where Fortify's migration has run, and keep three columns it created.
    authKitLedger('authkit_scratch_ledger');

    $migration->down();

    expect(Schema::hasColumns($table, [
        'two_factor_method', 'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at',
    ]))->toBeFalse();
});

it('reads the ledger by exact name, so a name that merely looks alike does not count', function (): void {
    $table = 'authkit_ledger_users_lookalike';
    $migration = authKitTwoFactorTable($table);

    // `_` is a single-character wildcard in SQL LIKE, so the old `%add_two_factor_columns_to_users_table`
    // pattern matched this name too, and kept columns no Fortify migration had created.
    authKitLedger('authkit_scratch_ledger', ['2024_01_01_000000_add_two_factorxcolumnsxtoxusersxtable']);

    $migration->down();

    expect(Schema::hasColumn($table, 'two_factor_secret'))->toBeFalse();
});

it('keeps the token table on rollback when the ledger says Sanctum\'s migration ran', function (): void {
    $migration = authKitTokensMigration();
    $migration->up();

    expect(Schema::hasTable('personal_access_tokens'))->toBeTrue();

    authKitLedger('authkit_scratch_ledger', ['2019_12_14_000001_create_personal_access_tokens_table']);

    $migration->down();

    expect(Schema::hasTable('personal_access_tokens'))->toBeTrue();
});

it('drops the token table it made, and does not read its own row as Sanctum\'s', function (): void {
    $migration = authKitTokensMigration();
    $migration->up();

    // This file's own name is in the ledger, as it is after a real migrate. It must not count as
    // Sanctum's, or the table this migration created would never be rolled back.
    authKitLedger('authkit_scratch_ledger', ['2026_12_09_000100_create_sanctum_personal_access_tokens_table']);

    $migration->down();

    expect(Schema::hasTable('personal_access_tokens'))->toBeFalse();
});

/**
 * A user model on a second database, with the same table name as the first.
 *
 * Both connections hold a table of this name, so a migration that ignores the connection still
 * finds one to alter and silently changes the wrong database rather than erroring.
 */
final class SecondDatabaseUser extends Simtabi\Laranail\AuthKit\Models\User
{
    protected $connection = 'authkit_second';

    protected $table = 'users';
}

/** A user model on a table of its own, to show the table is not the literal 'users'. */
final class OtherTableUser extends Simtabi\Laranail\AuthKit\Models\User
{
    protected $table = 'authkit_accounts';
}

it('adds the two-factor columns on the user model\'s own connection', function (): void {
    config()->set('database.connections.authkit_second', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    config()->set('laranail.authkit.user_model', SecondDatabaseUser::class);
    config()->set('laranail.authkit.two_factor.table', null);

    Schema::connection('authkit_second')->create('users', function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    try {
        $before = Schema::getColumnListing('users');

        authKitTwoFactorMigration()->up();

        expect(Schema::connection('authkit_second')->hasColumns('users', [
            'two_factor_method', 'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at',
        ]))->toBeTrue()
            ->and(Schema::getColumnListing('users'))->toBe($before, 'The default connection must be untouched.');
    } finally {
        Schema::connection('authkit_second')->drop('users');
        DB::purge('authkit_second');
    }
});

it('adds them to the user model\'s own table when no table is configured', function (): void {
    config()->set('laranail.authkit.user_model', OtherTableUser::class);
    config()->set('laranail.authkit.two_factor.table', null);

    Schema::create('authkit_accounts', function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    $before = Schema::getColumnListing('users');

    authKitTwoFactorMigration()->up();

    expect(Schema::hasColumn('authkit_accounts', 'two_factor_secret'))->toBeTrue()
        // A literal 'users' default sent the columns to a table the two-factor service never reads.
        ->and(Schema::getColumnListing('users'))->toBe($before);
});

it('still takes the configured table over the model\'s own', function (): void {
    config()->set('laranail.authkit.user_model', OtherTableUser::class);
    config()->set('laranail.authkit.two_factor.table', 'authkit_configured_users');

    Schema::create('authkit_configured_users', function (Blueprint $blueprint): void {
        $blueprint->id();
    });
    Schema::create('authkit_accounts', function (Blueprint $blueprint): void {
        $blueprint->id();
    });

    authKitTwoFactorMigration()->up();

    expect(Schema::hasColumn('authkit_configured_users', 'two_factor_secret'))->toBeTrue()
        ->and(Schema::hasColumn('authkit_accounts', 'two_factor_secret'))->toBeFalse();
});
