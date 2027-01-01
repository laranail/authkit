<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\ColumnDefinition;

/*
 * A host may replace what `$table->id()` means for its own tables -- a UUID primary key, say --
 * through a blueprint resolver. AuthKit's models do not generate keys, so its tables must say
 * "auto-incrementing integer" themselves or the first insert fails.
 */
it('keeps integer keys on its own tables when the host redefines id()', function (): void {
    $tables = ['passkeys', 'authkit_one_time_codes', 'authkit_login_attempts', 'authkit_username_history'];
    $schema = DB::connection()->getSchemaBuilder();

    foreach ($tables as $table) {
        $schema->dropIfExists($table);
    }

    $schema->blueprintResolver(static fn ($connection, $table, $callback) => new class($connection, $table, $callback) extends Blueprint
    {
        public function id($column = 'id'): ColumnDefinition
        {
            return $this->uuid($column)->primary();
        }
    });
    Schema::swap($schema);

    (require __DIR__ . '/../../database/migrations/tables/2026_12_11_000000_create_authkit_tables.php')->up();

    foreach ($tables as $table) {
        // Each engine names its own integer type; a UUID key would be none of these.
        expect(Schema::getColumnType($table, 'id'))->toBeIn(['integer', 'int', 'int8', 'bigint'], $table);
    }
});
