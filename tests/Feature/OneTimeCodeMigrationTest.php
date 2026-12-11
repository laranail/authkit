<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

const ONE_TIME_CODE_COLUMNS = ['id', 'identifier', 'token', 'attempts', 'expires_at', 'created_at', 'updated_at'];

it('creates and drops the configured one-time-code table', function (): void {
    $table = 'authkit_one_time_code_migration_codes';

    // The migration now creates and drops all five of authkit's tables, so it runs on a scratch
    // database of its own: its down() must not reach the tables this suite is using. The default
    // connection is put back whatever happens.
    expect(Schema::hasTable('users'))->toBeTrue();

    config()->set('database.connections.authkit_scratch', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    $previous = DB::getDefaultConnection();

    try {
        DB::setDefaultConnection('authkit_scratch');
        config()->set('laranail.authkit.one_time_codes.table', $table);

        $migration = require dirname(__DIR__, 2) . '/database/migrations/tables/2026_12_11_000000_create_authkit_tables.php';

        $migration->up();

        expect(Schema::hasTable($table))->toBeTrue()
            ->and(Schema::hasColumns($table, ONE_TIME_CODE_COLUMNS))->toBeTrue();

        $migration->down();

        expect(Schema::hasTable($table))->toBeFalse();
    } finally {
        DB::setDefaultConnection($previous);
        DB::purge('authkit_scratch');
    }
});

it('ships the columns laranail/otp ended with, so an existing table diffs empty', function (): void {
    // The published table is created by the suite, so this reads what applications receive.
    $table = config('laranail.authkit.one_time_codes.table');

    expect(Schema::hasTable($table))->toBeTrue()
        ->and(Schema::hasColumns($table, ONE_TIME_CODE_COLUMNS))->toBeTrue()
        ->and(Schema::getColumnListing($table))->toHaveCount(count(ONE_TIME_CODE_COLUMNS));
});
