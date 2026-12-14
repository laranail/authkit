<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/*
 * Sanctum's token table, for an application that never published Sanctum's own migration.
 *
 * Sanctum 4 only publishes its migration (`php artisan install:api`, or
 * `vendor:publish --tag=sanctum-migrations`), so a fresh application has no
 * `personal_access_tokens` table and every token this package issues fails. This creates it with
 * Sanctum's own columns when it is missing, and does nothing when it exists: Sanctum's migration is
 * published under a new timestamp, so it cannot share this file's name, and both will be recorded.
 *
 * It creates the table **whatever `tokens.driver` says**, which is a change: until 0.4 it returned
 * early for any driver but `sanctum`. A migration runs once, and configuration is read at the moment
 * it happens to run, so the driver that was configured that day decided whether the table would ever
 * exist. An application that migrated under `passport` and later moved to `sanctum` had no table and
 * no migration left to create one, and every token it issued failed -- a schema that depends on when
 * a setting was last changed rather than on what the application needs. The cost of the other
 * direction is one empty table in an application that never issues a Sanctum token, which `down()`
 * removes.
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.tokens')] class extends Migration
{
    public function up(): void
    {
        if (Schema::hasTable('personal_access_tokens')) {
            return;
        }

        // Sanctum 4's own columns, unchanged, so its PersonalAccessToken model works on this table.
        Schema::create('personal_access_tokens', function (Blueprint $table): void {
            $table->id();
            $table->morphs('tokenable');
            $table->text('name');
            $table->string('token', 64)->unique();
            $table->text('abilities')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamp('expires_at')->nullable()->index();
            $table->timestamps();
        });
    }

    /**
     * Drop the table only where this migration made it.
     *
     * Where Sanctum's own migration ran, the table and the tokens in it are Sanctum's, and its own
     * `down()` drops them. The migration ledger records which ran, as the two-factor migration
     * reads it for Fortify's columns.
     */
    public function down(): void
    {
        if ($this->sanctumMigrationHasRun()) {
            return;
        }

        Schema::dropIfExists('personal_access_tokens');
    }

    private function sanctumMigrationHasRun(): bool
    {
        $repository = app('migration.repository');

        // The framework's own ledger, so the table name an application configured
        // (`database.migrations`) and the migrator's own connection are honoured. A query against a
        // table named `migrations` here read neither, and answered "nothing has run" for both --
        // which here means dropping a table whose tokens belong to Sanctum.
        if (! $repository->repositoryExists()) {
            return false;
        }

        // By name, as published: the timestamp prefix changes on publish. Matched in PHP, because
        // `_` is a single-character wildcard in SQL `LIKE`. This file's own name is skipped: it
        // does not match the suffix today (it carries `sanctum_`), and reading the name from the
        // file keeps that true if the file is ever renamed.
        $self = pathinfo(__FILE__, PATHINFO_FILENAME);

        foreach ($repository->getRan() as $name) {
            $name = (string) $name;

            if ($name !== $self && str_ends_with($name, 'create_personal_access_tokens_table')) {
                return true;
            }
        }

        return false;
    }
};
