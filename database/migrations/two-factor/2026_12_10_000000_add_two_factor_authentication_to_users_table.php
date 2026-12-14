<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/**
 * Add the two-factor columns, each only where it is absent.
 *
 * Three of the four are also added by Fortify's own
 * `2014_10_12_200000_add_two_factor_columns_to_users_table`, which an application using
 * `laravel/fortify` may have published, and authkit's own base users table creates all four. The two
 * met at `duplicate column name: two_factor_secret` and neither migration could run, so each column
 * is added only when absent. `two_factor_method` is the one column this package owns; the other
 * three are Fortify's. On a base table this file therefore changes nothing, and it still adds the
 * column to any other `users` table, which is what keeps an application that never ran the base
 * migration working.
 *
 * Releases before 0.2.0 created `two_factor_method` as `enum('none','totp')`, which refuses any
 * method added since. Repairing that is a different job on every driver and has nothing in common
 * with adding a column, so it is its own migration:
 * `two-factor-upgrade/2026_12_11_000200_relax_two_factor_method_column_on_users_table.php`, which
 * reads the MySQL table-copy warning worth knowing before an upgrade. This file creates the column
 * as a plain string, so a fresh install needs nothing from it.
 *
 * Running this twice is safe, and so is running it on an application that already published the two
 * migrations this one replaces (0.2.0 created the columns, 0.2.1 relaxed the enum).
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.two_factor')] class extends Migration
{
    /** The three columns Fortify's own migration owns, in its order. */
    private const FORTIFY_COLUMNS = [
        'two_factor_secret',
        'two_factor_recovery_codes',
        'two_factor_confirmed_at',
    ];

    public function up(): void
    {
        [$table, $connection] = $this->users();
        $schema = Schema::connection($connection);

        $schema->table($table, function (Blueprint $blueprint) use ($schema, $table): void {
            if (! $schema->hasColumn($table, 'two_factor_method')) {
                // A string, not an enum. `$table->enum()` compiles to a CHECK constraint on
                // PostgreSQL and SQLite and to a native ENUM on MySQL and MariaDB, so adding a
                // method later means altering the application's own users table through three
                // different mechanisms -- and on PostgreSQL `enum(...)->change()` does not work at
                // all: `compileChange()` interpolates the column's type into
                // `alter column ... type ...`, and for an enum that type string is
                // `varchar(255) check (...)`, which is a syntax error there.
                //
                // 'none' is written out rather than read from the TwoFactorMethod enum: a
                // migration is frozen history, so a case renamed or removed there must not change
                // what this file does, nor stop it loading. That enum is still the allow-list every
                // write goes through.
                $blueprint->string('two_factor_method', 20)->default('none');
            }

            if (! $schema->hasColumn($table, 'two_factor_secret')) {
                $blueprint->text('two_factor_secret')->nullable();
            }

            if (! $schema->hasColumn($table, 'two_factor_recovery_codes')) {
                $blueprint->text('two_factor_recovery_codes')->nullable();
            }

            if (! $schema->hasColumn($table, 'two_factor_confirmed_at')) {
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
     * The discriminator is the migration ledger, which records what actually ran rather than what
     * happens to be installed: a Fortify application that published its migration is a different
     * case from one that did not.
     */
    public function down(): void
    {
        [$table, $connection] = $this->users();
        $schema = Schema::connection($connection);

        $columns = ['two_factor_method'];

        if (! $this->fortifyMigrationHasRun()) {
            $columns = array_merge($columns, self::FORTIFY_COLUMNS);
        }

        $present = array_values(array_filter(
            $columns,
            static fn (string $column): bool => $schema->hasColumn($table, $column),
        ));

        if ($present === []) {
            return;
        }

        $schema->table($table, function (Blueprint $blueprint) use ($present): void {
            $blueprint->dropColumn($present);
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
        // A query against a table named `migrations` here was wrong twice over, and both ways failed towards data loss:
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
};
