<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

/**
 * Add the two-factor columns, without colliding with Fortify's own migration.
 *
 * Three of these four columns are also added by Fortify's
 * `2014_10_12_200000_add_two_factor_columns_to_users_table`, which ships enabled in any application
 * using `laravel/fortify`. `docs/installation.md` tells applications to publish this tag, so the two
 * met at `duplicate column name: two_factor_secret` and neither migration could run. Each column is
 * therefore added only when absent, which also makes running this twice safe.
 *
 * `two_factor_method` is the one column this package owns; the other three are Fortify's.
 */
return new class extends Migration
{
    /** The three columns Fortify's own migration owns, in its order. */
    private const FORTIFY_COLUMNS = [
        'two_factor_secret',
        'two_factor_recovery_codes',
        'two_factor_confirmed_at',
    ];

    public function up(): void
    {
        $table = $this->table();

        Schema::table($table, function (Blueprint $blueprint) use ($table): void {
            if (! Schema::hasColumn($table, 'two_factor_method')) {
                // A string, not an enum. `$table->enum()` compiles to a CHECK constraint on
                // PostgreSQL and SQLite and to a native ENUM on MySQL and MariaDB, so adding a
                // method later means altering the application's own users table through three
                // different mechanisms -- and on PostgreSQL `enum(...)->change()` does not work at
                // all: `compileChange()` interpolates the column's type into
                // `alter column ... type ...`, and for an enum that type string is
                // `varchar(255) check (...)`, which is a syntax error there.
                //
                // The allow-list is `Enums\TwoFactorMethod`, which is where every write goes.
                $blueprint->string('two_factor_method', 20)->default('none');
            }

            if (! Schema::hasColumn($table, 'two_factor_secret')) {
                $blueprint->text('two_factor_secret')->nullable();
            }

            if (! Schema::hasColumn($table, 'two_factor_recovery_codes')) {
                $blueprint->text('two_factor_recovery_codes')->nullable();
            }

            if (! Schema::hasColumn($table, 'two_factor_confirmed_at')) {
                $blueprint->timestamp('two_factor_confirmed_at')->nullable();
            }
        });
    }

    /**
     * Drop only what this package is entitled to drop.
     *
     * `two_factor_method` is ours. The other three are Fortify's, and where Fortify's migration has
     * run it will drop them in its own `down()` -- dropping them here would destroy another
     * package's columns, and the enrolled secrets in them, on a rollback that was only ever meant to
     * remove this package's own change. Where Fortify's migration has **not** run, `up()` above
     * created all four, so leaving three behind would leak them instead.
     *
     * The discriminator is the `migrations` table, which records what actually ran rather than what
     * happens to be installed: a Fortify application that published its migration is a different
     * case from one that did not.
     */
    public function down(): void
    {
        $table = $this->table();

        $columns = ['two_factor_method'];

        if (! $this->fortifyMigrationHasRun()) {
            $columns = array_merge($columns, self::FORTIFY_COLUMNS);
        }

        $present = array_values(array_filter(
            $columns,
            static fn (string $column): bool => Schema::hasColumn($table, $column),
        ));

        if ($present === []) {
            return;
        }

        Schema::table($table, function (Blueprint $blueprint) use ($present): void {
            $blueprint->dropColumn($present);
        });
    }

    /**
     * Has Fortify's own two-factor migration run on this connection?
     *
     * Read by name rather than by class, because the file is published into the application's own
     * `database/migrations` and its timestamp prefix travels with it. A missing `migrations` table
     * means nothing has run through the migrator at all -- a package test driving `up()` by hand --
     * so the answer is no.
     */
    private function fortifyMigrationHasRun(): bool
    {
        if (! Schema::hasTable('migrations')) {
            return false;
        }

        return DB::table('migrations')
            ->where('migration', 'like', '%add_two_factor_columns_to_users_table')
            ->exists();
    }

    private function table(): string
    {
        return (string) config('laranail.authkit.two_factor.table', 'users');
    }
};
