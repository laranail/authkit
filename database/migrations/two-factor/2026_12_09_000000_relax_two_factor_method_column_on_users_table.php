<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;

/**
 * Relax an existing `two_factor_method` column from a two-value enum to a plain string.
 *
 * An application that installed before this release carries `enum('none','totp')`, which refuses
 * any method added since. Fresh installs get a string from the create migration and need nothing,
 * so each branch below detects the enum and is a no-op without it -- running this twice is safe.
 *
 * On MySQL and MariaDB this crosses type families, so it runs as `ALGORITHM=COPY`: a full table copy
 * under a metadata lock, on the application's own users table. Run it in a window, or through
 * gh-ost or pt-online-schema-change. PostgreSQL only drops a constraint, which is catalog-only and
 * instant; SQLite rebuilds the table, which Laravel does for any `change()` there.
 */
return new class extends Migration
{
    public function up(): void
    {
        $table = $this->table();
        $driver = DB::connection()->getDriverName();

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
     * Restore the two-value enum, refusing rather than discarding a method it cannot hold.
     *
     * Truncating `two_factor_method` would silently disable a factor the account had enrolled,
     * which is authentication state and not this migration's to destroy.
     */
    public function down(): void
    {
        $table = $this->table();
        $driver = DB::connection()->getDriverName();
        $legacy = [TwoFactorMethod::NONE->value, TwoFactorMethod::TOTP->value];

        $beyond = DB::table($table)->whereNotIn('two_factor_method', $legacy)->count();

        if ($beyond > 0) {
            throw new RuntimeException(
                "Cannot restore the two-value [two_factor_method] enum: {$beyond} row(s) hold another "
                . 'method. Disable those factors first, then roll back.',
            );
        }

        match ($driver) {
            'mysql', 'mariadb', 'sqlite' => Schema::table($table, function (Blueprint $blueprint) use ($legacy): void {
                $blueprint->enum('two_factor_method', $legacy)->default(TwoFactorMethod::NONE->value)->change();
            }),
            'pgsql' => DB::statement(sprintf(
                'alter table %s add constraint %s check (%s in (%s))',
                $this->wrap($table),
                $this->wrap($table . '_two_factor_method_check'),
                $this->wrap('two_factor_method'),
                "'" . implode("', '", $legacy) . "'",
            )),
            default => throw new RuntimeException(
                "Driver [{$driver}] is not supported by laranail/authkit; see docs/installation.md.",
            ),
        };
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

    private function table(): string
    {
        return (string) config('laranail.authkit.two_factor.table', 'users');
    }

    private function wrap(string $identifier): string
    {
        return DB::connection()->getQueryGrammar()->wrap($identifier);
    }
};
