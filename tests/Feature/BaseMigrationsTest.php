<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Simtabi\Laranail\AuthKit\Commands\InstallBaseCommand;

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
    $published = Illuminate\Support\ServiceProvider::pathsToPublish(null, InstallBaseCommand::PUBLISH_TAG);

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
