<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;

/**
 * Relax a `two_factor_method` column that an older release created as `enum('none','totp')`.
 *
 * Releases before 0.2.0 created it as a database enum, which refuses any method added since. The
 * repair is driver-specific and has nothing in common with adding a column, so it lives here rather
 * than inside the migration that adds the columns: that one is three lines per column and runs on
 * every install, while this one is three driver-specific rebuilds that only an application upgrading
 * from before 0.2.0 needs. Separated, it can be read, published and -- once no supported release
 * created that enum -- retired on its own.
 *
 * A fresh install finds a plain string column and changes nothing, so running it is harmless and
 * running it twice is too.
 *
 * On MySQL and MariaDB this crosses type families, so it runs as `ALGORITHM=COPY`: a full table copy
 * under a metadata lock, on the application's own users table. Run it in a window, or through gh-ost
 * or pt-online-schema-change. PostgreSQL only drops a constraint, which is catalog-only and instant;
 * SQLite rebuilds the table, which Laravel does for any `change()` there.
 */
return new class extends Migration
{
    public function up(): void
    {
        [$table, $connection] = $this->users();
        $schema = Schema::connection($connection);

        // Nothing to relax where the column was never created: an application that has not run the
        // two-factor migration, or has it published and not yet migrated.
        if (! $schema->hasTable($table) || ! $schema->hasColumn($table, 'two_factor_method')) {
            return;
        }

        $driver = DB::connection($connection)->getDriverName();

        match ($driver) {
            'mysql', 'mariadb' => $this->relaxNativeEnum($table, $connection),
            'pgsql'            => $this->dropCheckConstraints($table, $connection),
            'sqlite'           => $this->rebuildWithoutCheck($table, $connection),
            default            => throw new RuntimeException(
                "Driver [{$driver}] is not supported by laranail/authkit; see docs/installation.md.",
            ),
        };
    }

    /**
     * Nothing, on purpose.
     *
     * Putting the enum back would refuse every row holding a method it never allowed, and a column
     * that accepts more values than before harms no application. The column itself belongs to the
     * two-factor migration, whose own `down()` drops it.
     */
    public function down(): void
    {
    }

    /** MySQL and MariaDB report the native type, so the enum is visible without reading any DDL. */
    private function relaxNativeEnum(string $table, ?string $connection): void
    {
        $column = collect(Schema::connection($connection)->getColumns($table))
            ->firstWhere('name', 'two_factor_method');

        if (($column['type_name'] ?? null) !== 'enum') {
            return;
        }

        Schema::connection($connection)->table($table, function (Blueprint $blueprint): void {
            // `change()` drops every modifier it does not restate, so the default is restated here.
            // The column carries no comment, charset override or index today; re-check that before
            // adding one rather than trusting this line.
            $blueprint->string('two_factor_method', 20)->default('none')->change();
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
    private function dropCheckConstraints(string $table, ?string $connection): void
    {
        $constraints = DB::connection($connection)->select(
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

            DB::connection($connection)->statement(sprintf(
                'alter table %s drop constraint %s',
                $this->wrap($table, $connection),
                $this->wrap((string) $constraint->name, $connection),
            ));
        }
    }

    /**
     * SQLite keeps the CHECK in the table's own DDL, which is the only place it can be read.
     *
     * `PRAGMA table_info` reports the declared type and omits the constraint entirely, so a check
     * built on it would report every column clean.
     */
    private function rebuildWithoutCheck(string $table, ?string $connection): void
    {
        $ddl = (string) DB::connection($connection)->table('sqlite_master')
            ->where('type', 'table')
            ->where('name', $table)
            ->value('sql');

        if (! preg_match('/check\s*\(\s*"?two_factor_method"?/i', $ddl)) {
            return;
        }

        Schema::connection($connection)->table($table, function (Blueprint $blueprint): void {
            $blueprint->string('two_factor_method', 20)->default('none')->change();
        });
    }

    /**
     * The table these columns belong on, and the connection it lives on.
     *
     * `two_factor.table` still wins where it is set, so an application pointing this at a table of
     * its own is unaffected. Where it is not set, both come from authkit's user model, as the
     * password-change migration already resolves them.
     *
     * The connection is the part that was missing. Every statement here went through the `Schema`
     * facade, which answers for the default connection, so on an application whose user model lives
     * on a second database the columns were added to whatever table of that name the default
     * connection happened to hold -- and the two-factor service then read a table without them. The
     * literal `'users'` default was wrong the same way for a model on another table.
     *
     * @return array{0: string, 1: string|null}
     */
    private function users(): array
    {
        $configured = config('laranail.authkit.two_factor.table');
        $model = $this->userModel();

        return [
            is_string($configured) && $configured !== '' ? $configured : $model->getTable(),
            $model->getConnectionName(),
        ];
    }

    private function userModel(): Model
    {
        $model = UserModelResolver::resolve();
        $instance = new $model;

        if (! $instance instanceof Model) {
            throw new LogicException(sprintf('[%s] is not an Eloquent model.', $model));
        }

        return $instance;
    }

    private function wrap(string $identifier, ?string $connection): string
    {
        return DB::connection($connection)->getQueryGrammar()->wrap($identifier);
    }
};
