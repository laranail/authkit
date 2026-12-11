<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;

/**
 * Add the two-factor columns, and bring an older `two_factor_method` column up to date.
 *
 * Three of the four columns are also added by Fortify's own
 * `2014_10_12_200000_add_two_factor_columns_to_users_table`, which ships enabled in any application
 * using `laravel/fortify`. The two met at `duplicate column name: two_factor_secret` and neither
 * migration could run, so each column is added only when absent. `two_factor_method` is the one
 * column this package owns; the other three are Fortify's.
 *
 * Releases before 0.2.0 created `two_factor_method` as `enum('none','totp')`, which refuses any
 * method added since. This migration replaces the two files that handled that (the create migration
 * and the one that relaxed the enum), so an application that ran either, both or neither ends in the
 * same place: all four columns present, and `two_factor_method` a plain string. A fresh install gets
 * the string straight away and the relax step finds no enum to change. Running it twice is safe.
 *
 * On MySQL and MariaDB relaxing an enum crosses type families, so it runs as `ALGORITHM=COPY`: a full
 * table copy under a metadata lock, on the application's own users table. Run it in a window, or
 * through gh-ost or pt-online-schema-change. PostgreSQL only drops a constraint, which is
 * catalog-only and instant; SQLite rebuilds the table, which Laravel does for any `change()` there.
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
        $driver = DB::connection()->getDriverName();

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
                $blueprint->string('two_factor_method', 20)->default(TwoFactorMethod::NONE->value);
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

        match ($driver) {
            'mysql', 'mariadb' => $this->relaxNativeEnum($table),
            'pgsql'            => $this->dropCheckConstraints($table),
            'sqlite'           => $this->rebuildWithoutCheck($table),
            default            => throw new RuntimeException(
                "Driver [{$driver}] is not supported by laranail/authkit; see docs/installation.md.",
            ),
        };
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
     * The discriminator is the migration ledger, which records what actually ran rather than what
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

    /** MySQL and MariaDB report the native type, so the enum is visible without reading any DDL. */
    private function relaxNativeEnum(string $table): void
    {
        $column = collect(Schema::getColumns($table))
            ->firstWhere('name', 'two_factor_method');

        if (($column['type_name'] ?? null) !== 'enum') {
            return;
        }

        Schema::table($table, function (Blueprint $blueprint): void {
            // `change()` drops every modifier it does not restate, so the default is restated here.
            // The column carries no comment, charset override or index today; re-check that before
            // adding one rather than trusting this line.
            $blueprint->string('two_factor_method', 20)->default(TwoFactorMethod::NONE->value)->change();
        });
    }

    /**
     * PostgreSQL compiles an enum to `varchar(255)` plus a CHECK, so only the CHECK must go.
     *
     * Each constraint is dropped by the name the catalog reports. A guessed
     * `<table>_two_factor_method_check` is wrong as soon as a second unnamed check exists on the
     * same column -- PostgreSQL names that one `..._check1` -- and `drop constraint if exists` then
     * succeeds having dropped nothing, leaving the column refusing a new method with a green
     * migration behind it.
     */
    private function dropCheckConstraints(string $table): void
    {
        $constraints = DB::select(
            <<<'SQL'
            select con.conname as name, pg_get_constraintdef(con.oid) as definition
            from pg_constraint con
            join pg_class rel on rel.oid = con.conrelid
            join pg_namespace nsp on nsp.oid = rel.relnamespace
            where rel.relname = ? and con.contype = 'c' and nsp.nspname = current_schema()
            SQL,
            [$table],
        );

        foreach ($constraints as $constraint) {
            if (! str_contains((string) $constraint->definition, 'two_factor_method')) {
                continue;
            }

            DB::statement(sprintf(
                'alter table %s drop constraint %s',
                $this->wrap($table),
                $this->wrap((string) $constraint->name),
            ));
        }
    }

    /**
     * SQLite keeps the CHECK in the table's own DDL, which is the only place it can be read.
     *
     * `PRAGMA table_info` reports the declared type and omits the constraint entirely, so a check
     * built on it would report every column clean.
     */
    private function rebuildWithoutCheck(string $table): void
    {
        $ddl = (string) DB::table('sqlite_master')
            ->where('type', 'table')
            ->where('name', $table)
            ->value('sql');

        if (! preg_match('/check\s*\(\s*"?two_factor_method"?/i', $ddl)) {
            return;
        }

        Schema::table($table, function (Blueprint $blueprint): void {
            $blueprint->string('two_factor_method', 20)->default(TwoFactorMethod::NONE->value)->change();
        });
    }

    /**
     * Has Fortify's own two-factor migration run on this connection?
     *
     * Read by name rather than by class, because the file is published into the application's own
     * `database/migrations` and its timestamp prefix travels with it. A ledger that does not exist
     * means nothing has run through the migrator at all -- a package test driving `up()` by hand --
     * so the answer is no.
     */
    private function fortifyMigrationHasRun(): bool
    {
        $repository = app('migration.repository');

        // The framework's own ledger, not a query against a table named here. Reading
        // `DB::table('migrations')` was wrong twice over, and both ways failed towards data loss:
        // an application that renames the ledger (`database.migrations`) looked like one where
        // nothing had run, and so did one whose migrator uses a connection of its own -- and a
        // "no" here means `down()` drops Fortify's three columns, with every enrolled secret in
        // them. The repository reads the configured table on the migrator's own connection.
        if (! $repository->repositoryExists()) {
            return false;
        }

        // Matched in PHP, because `_` is a single-character wildcard in SQL `LIKE`: the old
        // pattern also matched names that merely look like this one.
        foreach ($repository->getRan() as $name) {
            if (str_ends_with((string) $name, 'add_two_factor_columns_to_users_table')) {
                return true;
            }
        }

        return false;
    }

    private function table(): string
    {
        return (string) config('laranail.authkit.two_factor.table', 'users');
    }

    private function wrap(string $identifier): string
    {
        return DB::connection()->getQueryGrammar()->wrap($identifier);
    }
};
