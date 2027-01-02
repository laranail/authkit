<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;
use Simtabi\Laranail\AuthKit\Commands\InstallBaseCommand;
use Illuminate\Database\UniqueConstraintViolationException;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * The base migrations run on a scratch database of their own, because they create the `users` table
 * the rest of the suite already has. The default connection is put back whatever happens.
 */
function onScratchDatabase(callable $test): void
{
    config()->set('database.connections.authkit_scratch', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    $previous = DB::getDefaultConnection();

    try {
        DB::setDefaultConnection('authkit_scratch');
        $test();
    } finally {
        DB::setDefaultConnection($previous);
        DB::purge('authkit_scratch');
    }
}

/** @return list<object> */
function baseMigrations(): array
{
    $files = glob(dirname(__DIR__, 2) . '/database/migrations/base/*.php');

    // Non-vacuity: three files, or every assertion below runs over nothing.
    expect($files)->toHaveCount(3);

    return array_map(static fn (string $file): object => require $file, $files);
}

it('creates every base table, and none twice', function (): void {
    onScratchDatabase(function (): void {
        foreach (baseMigrations() as $migration) {
            $migration->up();
            $migration->up();
        }

        foreach (InstallBaseCommand::BASE_TABLES as $table) {
            expect(Schema::hasTable($table))->toBeTrue("[{$table}] was not created");
        }
    });
});

it('leaves a table that already holds rows exactly as it is', function (): void {
    onScratchDatabase(function (): void {
        Schema::create('users', function ($table): void {
            $table->id();
            $table->string('email');
            $table->string('nickname');
        });
        DB::table('users')->insert(['email' => 'a@example.test', 'nickname' => 'kept']);

        foreach (baseMigrations() as $migration) {
            $migration->up();
        }

        expect(DB::table('users')->value('nickname'))->toBe('kept')
            ->and(Schema::hasColumn('users', 'name'))->toBeFalse()
            ->and(Schema::hasTable('sessions'))->toBeTrue();
    });
});

it('drops what it made on rollback', function (): void {
    onScratchDatabase(function (): void {
        $migrations = baseMigrations();

        foreach ($migrations as $migration) {
            $migration->up();
        }

        foreach ($migrations as $migration) {
            $migration->down();
        }

        foreach (InstallBaseCommand::BASE_TABLES as $table) {
            expect(Schema::hasTable($table))->toBeFalse("[{$table}] was not dropped");
        }
    });
});

it('publishes the base migrations under the skeleton\'s own file names', function (): void {
    $published = ServiceProvider::pathsToPublish(null, InstallBaseCommand::PUBLISH_TAG);

    expect($published)->toHaveCount(1);

    $names = array_map('basename', glob(dirname(__DIR__, 2) . '/database/migrations/base/*.php'));

    expect($names)->toBe([
        '0001_01_01_000000_create_users_table.php',
        '0001_01_01_000001_create_cache_table.php',
        '0001_01_01_000002_create_jobs_table.php',
    ]);
});

it('creates every authkit table in one migration, leaves existing ones alone, and drops them all on rollback', function (): void {
    onScratchDatabase(function (): void {
        $migration = require dirname(__DIR__, 2) . '/database/migrations/tables/2026_12_11_000000_create_authkit_tables.php';
        $tables = ['authkit_account_lockouts', 'authkit_one_time_codes', 'passkeys', 'authkit_session_states', 'authkit_login_attempts'];

        // One table already holds a row, as on an install that ran the five earlier files.
        Schema::create('authkit_account_lockouts', function ($table): void {
            $table->string('account_key', 64)->primary();
            $table->unsignedInteger('failed_attempts')->default(0);
            $table->unsignedBigInteger('locked_until')->nullable();
        });
        DB::table('authkit_account_lockouts')->insert(['account_key' => 'kept', 'failed_attempts' => 3]);

        $migration->up();
        $migration->up();

        foreach ($tables as $table) {
            expect(Schema::hasTable($table))->toBeTrue("[{$table}] was not created");
        }

        expect(DB::table('authkit_account_lockouts')->value('failed_attempts'))->toBe(3);

        $migration->down();

        foreach ($tables as $table) {
            expect(Schema::hasTable($table))->toBeFalse("[{$table}] was not dropped");
        }
    });
});

it('creates the two-factor columns Fortify declares, with the types Fortify declares', function (): void {
    // Read from Fortify's own published migration rather than from a list written here, so a
    // Fortify release that adds a fourth column or changes a type fails this test instead of
    // silently leaving authkit's base table one column short.
    $fortify = glob(dirname(__DIR__, 2) . '/vendor/laravel/fortify/database/migrations/*add_two_factor_columns_to_users_table.php');

    expect($fortify)->toHaveCount(1, "Fortify's two-factor migration was not found; this test cannot compare against it");

    preg_match_all(
        '/\$table->(\w+)\(\s*\x27(two_factor_\w+)\x27/',
        (string) file_get_contents($fortify[0]),
        $matches,
        PREG_SET_ORDER,
    );

    $expected = [];

    foreach ($matches as $match) {
        $expected[$match[2]] = $match[1];
    }

    // Non-vacuity: a regex that stopped matching would make every assertion below pass over nothing.
    expect($expected)->toHaveCount(3);

    $users = (string) file_get_contents(dirname(__DIR__, 2) . '/database/migrations/base/0001_01_01_000000_create_users_table.php');

    foreach ($expected as $column => $type) {
        expect($users)->toContain("\$table->{$type}('{$column}')->nullable()");
    }

    onScratchDatabase(function () use ($expected): void {
        foreach (baseMigrations() as $migration) {
            $migration->up();
        }

        expect(Schema::hasColumns('users', array_keys($expected)))->toBeTrue();

        // Fortify's three are here, and authkit's own column beside them.
        expect(Schema::hasColumn('users', 'two_factor_method'))->toBeTrue();
    });
});

it('creates two_factor_method as a short string that defaults to none, not as an enum', function (): void {
    onScratchDatabase(function (): void {
        foreach (baseMigrations() as $migration) {
            $migration->up();
        }

        $column = collect(Schema::getColumns('users'))->firstWhere('name', 'two_factor_method');

        // Non-vacuity: the column must be found, or every assertion below reads from null.
        expect($column)->not->toBeNull()
            ->and($column['nullable'])->toBeFalse()
            ->and(strtolower((string) $column['type_name']))->not->toBe('enum')
            ->and(strtolower((string) $column['type_name']))->toContain('char');

        DB::table('users')->insert(['name' => 'Ama Mensah', 'email' => 'ama@example.com', 'password' => TestCredentials::password()]);
        expect(DB::table('users')->value('two_factor_method'))->toBe('none');

        // Every method the enum has ever had, and one it has not: a string refuses nothing here, and
        // the enum remains the allow-list every write goes through.
        // Written directly, not inside `expect(fn)->not->toThrow()`: Pest passes that form even when the
        // closure throws, so a CHECK-constrained enum column would have gone unnoticed here.
        foreach (['totp', 'email', 'sms'] as $method) {
            DB::table('users')->update(['two_factor_method' => $method]);

            expect(DB::table('users')->value('two_factor_method'))->toBe($method);
        }
    });
});

it('composes with the two-factor migration, which finds all four columns present and adds nothing', function (): void {
    onScratchDatabase(function (): void {
        foreach (baseMigrations() as $migration) {
            $migration->up();
        }

        $before = Schema::getColumnListing('users');

        config()->set('laranail.authkit.two_factor.table', 'users');

        // The real failure this guards against: Fortify's columns already present, so a two-factor
        // migration that added them unconditionally would fail here on a duplicate column.
        $twoFactor = require dirname(__DIR__, 2) . '/database/migrations/two-factor/2026_12_10_000000_add_two_factor_authentication_to_users_table.php';
        $twoFactor->up();

        $added = array_values(array_diff(Schema::getColumnListing('users'), $before));

        // Non-vacuity: the two-factor migration must have run against a table that already held its
        // own column, or "adds nothing" would be asserted over a migration that never executed.
        expect($before)->toContain('two_factor_method')
            ->and($added)->toBe([]);
    });
});

it('creates the name columns beside name, never instead of it', function (): void {
    onScratchDatabase(function (): void {
        foreach (baseMigrations() as $migration) {
            $migration->up();
        }

        // `name` is what Fortify's registration writes and what UpdateUserProfileInformation
        // updates, so a change that replaces it with firstname/lastname breaks both. It is listed
        // first deliberately: this case exists because that replacement was once proposed.
        expect(Schema::hasColumn('users', 'name'))->toBeTrue();

        foreach (['firstname', 'lastname', 'username'] as $column) {
            expect(Schema::hasColumn('users', $column))->toBeTrue();
        }

        // The three additions are nullable: an application that collects one display name must not
        // be forced to invent two halves of it, and one that never uses usernames must not be
        // forced to invent those either.
        $nullable = collect(Schema::getColumns('users'))
            ->filter(fn (array $column): bool => in_array($column['name'], ['firstname', 'lastname', 'username'], true))
            ->every(fn (array $column): bool => $column['nullable'] === true);

        expect($nullable)->toBeTrue('firstname, lastname and username must be nullable');
        expect(collect(Schema::getColumns('users'))->firstWhere('name', 'name')['nullable'])->toBeFalse();
    });
});

it('makes username unique, because an identifier can be looked up against it', function (): void {
    onScratchDatabase(function (): void {
        foreach (baseMigrations() as $migration) {
            $migration->up();
        }

        $unique = collect(Schema::getIndexes('users'))
            ->filter(fn (array $index): bool => $index['columns'] === ['username'])
            ->contains(fn (array $index): bool => $index['unique'] === true);

        expect($unique)->toBeTrue('username must carry a unique index');

        // The constraint is the point, so prove the database enforces it rather than trusting the
        // index listing: two accounts cannot hold the same handle.
        // Generated per run: a literal here is reported as a leaked credential by the scanners,
        // whatever its strength, and the value plays no part in what is being asserted.
        $hash = Hash::make(TestCredentials::password());

        DB::table('users')->insert(['name' => 'Ama', 'username' => 'ama', 'email' => 'ama@example.test', 'password' => $hash]);

        expect(fn () => DB::table('users')->insert([
            'name' => 'Kofi', 'username' => 'ama', 'email' => 'kofi@example.test', 'password' => $hash,
        ]))->toThrow(UniqueConstraintViolationException::class);

        // And any number of accounts may have none: nullable and unique coexist on every driver.
        DB::table('users')->insert(['name' => 'No handle', 'email' => 'a@example.test', 'password' => $hash]);
        DB::table('users')->insert(['name' => 'Also none', 'email' => 'b@example.test', 'password' => $hash]);

        expect(DB::table('users')->whereNull('username')->count())->toBe(2);
    });
});
