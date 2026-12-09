<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;

const ONE_TIME_CODE_COLUMNS = ['id', 'identifier', 'token', 'attempts', 'expires_at', 'created_at', 'updated_at'];

it('creates and drops the configured one-time-code table', function (): void {
    $table = 'authkit_one_time_code_migration_codes';

    // Touch the database before changing the name. Unlike the two-factor path, this migration is
    // loaded by the suite, and LazilyRefreshDatabase defers the migration run until the first
    // query -- so setting the name first makes the suite's own run create the scratch table, and
    // the explicit up() below then fails with "table already exists".
    expect(Schema::hasTable('users'))->toBeTrue();

    config()->set('laranail.authkit.one_time_codes.table', $table);

    $migration = require dirname(__DIR__, 2) . '/database/migrations/one-time-codes/2026_12_08_000000_create_authkit_one_time_codes_table.php';

    $migration->up();

    expect(Schema::hasTable($table))->toBeTrue()
        ->and(Schema::hasColumns($table, ONE_TIME_CODE_COLUMNS))->toBeTrue();

    $migration->down();

    expect(Schema::hasTable($table))->toBeFalse();

    Schema::dropIfExists($table);
});

it('ships the columns laranail/otp ended with, so an existing table diffs empty', function (): void {
    // The published table is created by the suite, so this reads what applications receive.
    $table = config('laranail.authkit.one_time_codes.table');

    expect(Schema::hasTable($table))->toBeTrue()
        ->and(Schema::hasColumns($table, ONE_TIME_CODE_COLUMNS))->toBeTrue()
        ->and(Schema::getColumnListing($table))->toHaveCount(count(ONE_TIME_CODE_COLUMNS));
});
