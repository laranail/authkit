<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/**
 * The users, password-reset and sessions tables, as Laravel's application skeleton creates them.
 *
 * Publish-only, and published under the skeleton's own file name so that it takes the place of the
 * skeleton's file instead of sitting beside it: the migrator keys migrations by name, so an
 * application that already ran the skeleton's migration sees this one as done. Each table is created
 * only when absent, so a database that already holds any of them is left exactly as it is.
 * `php artisan laranail::authkit.install-base` does the publishing, and lists what it replaces first.
 *
 * This is the base table `Simtabi\Laranail\AuthKit\Models\User` reads. It carries the three
 * two-factor columns Fortify defines, because an authkit application needs them anyway: without them
 * the base table cannot hold a second factor at all, and `two_factor_secret` is what
 * `TwoFactorAuthentication` reads on every sign-in. They are declared exactly as Fortify declares
 * them -- two nullable `text` columns and a nullable `timestamp`, in its order, after `password` --
 * so the table Fortify's own features expect is the table this creates.
 *
 * It also carries `two_factor_method`, authkit's own column, after those three. The service reads the
 * column on every sign-in just as it reads `two_factor_secret`, so a table without it could not say
 * which factor an account has enrolled. The two-factor migration still adds the column where it is
 * absent, which is every application whose `users` table this file did not create; on a base table it
 * finds all four present and changes nothing, so publishing
 * `--tag=laranail::authkit-two-factor-migrations` is no longer needed to enrol a factor here.
 *
 * > **Do not also run Fortify's published two-factor migration.** Fortify publishes
 * > `2014_10_12_200000_add_two_factor_columns_to_users_table` rather than loading it, and that file
 * > adds the three columns with no existence check. Published into an application whose `users`
 * > table already has them, it fails with `duplicate column name: two_factor_secret` and the whole
 * > `migrate` run stops. An application using this base table deletes that published file, or never
 * > publishes it: `php artisan laranail::authkit.install-base` says so before it writes anything.
 * > The columns are identical either way, so nothing is lost by dropping Fortify's copy.
 *
 * ## The name columns
 *
 * `name` is the skeleton's column and is required, because Fortify's registration writes it and
 * `Actions\UpdateUserProfileInformation` updates it. `firstname` and `lastname` sit beside it and
 * are nullable: an application that collects one display name should not have to invent two halves
 * of it, and one that collects both can leave `name` to be composed from them.
 *
 * `username` is nullable and **unique**. `login.identifiers` can authenticate against it, so two
 * accounts holding the same handle would make an identifier ambiguous and the lookup would resolve
 * by insertion order. Nullable and unique coexist on every driver this package supports, because
 * NULLs do not compare equal in any of them.
 *
 * The other columns authkit's features add (a forced password change, when a username was last
 * chosen) come from their own migrations, on top of this one.
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.base_users')] class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('users')) {
            Schema::create('users', function (Blueprint $table): void {
                $table->id();

                // `name` stays, and stays required: it is what Laravel's skeleton creates, what
                // Fortify's registration writes, and what `Actions\UpdateUserProfileInformation`
                // updates. The three below are additions beside it, not a replacement for it.
                $table->string('name');

                // Nullable, because an application that only ever collects a single display name
                // must not be forced to invent two halves of it. Fill them where the form asks.
                $table->string('firstname')->nullable();
                $table->string('lastname')->nullable();

                // Unique, because `login.identifiers` can authenticate against this column: a
                // second account holding the same handle would make the identifier ambiguous, and
                // the lookup would resolve by insertion order. Nullable and unique together are
                // what every supported driver needs here -- NULLs do not compare equal on sqlite,
                // mysql, mariadb or pgsql, so any number of accounts may have no username at all.
                $table->string('username')->nullable()->unique();

                $table->string('email')->unique();
                $table->timestamp('email_verified_at')->nullable();
                $table->string('password');

                // Fortify's three, declared as its own migration declares them and in its order.
                // Column types are literal here on purpose: a migration is frozen history, so it
                // must not read a type from code that can change under it.
                $table->text('two_factor_secret')->nullable();
                $table->text('two_factor_recovery_codes')->nullable();
                $table->timestamp('two_factor_confirmed_at')->nullable();

                // authkit's own, and a string, not an enum. `$table->enum()` compiles to a CHECK
                // constraint on PostgreSQL and SQLite and to a native ENUM on MySQL and MariaDB, so
                // adding a method later means altering the application's own users table through
                // three different mechanisms -- and on PostgreSQL `enum(...)->change()` does not
                // work at all: `compileChange()` interpolates the column's type into
                // `alter column ... type ...`, and for an enum that type string is
                // `varchar(255) check (...)`, which is a syntax error there.
                //
                // 'none' is written out rather than read from the TwoFactorMethod enum: a migration
                // is frozen history, so a case renamed or removed there must not change what this
                // file does, nor stop it loading. That enum is still the allow-list every write
                // goes through. The two-factor migration declares the column the same way.
                $table->string('two_factor_method', 20)->default('none');

                $table->rememberToken();
                $table->timestamps();
            });
        }

        if (! Schema::hasTable('password_reset_tokens')) {
            Schema::create('password_reset_tokens', function (Blueprint $table): void {
                $table->string('email')->primary();
                $table->string('token');
                $table->timestamp('created_at')->nullable();
            });
        }

        if (! Schema::hasTable('sessions')) {
            Schema::create('sessions', function (Blueprint $table): void {
                $table->string('id')->primary();
                $table->foreignId('user_id')->nullable()->index();
                $table->string('ip_address', 45)->nullable();
                $table->text('user_agent')->nullable();
                $table->longText('payload');
                $table->integer('last_activity')->index();
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('sessions');
        Schema::dropIfExists('password_reset_tokens');
        Schema::dropIfExists('users');
    }
};
