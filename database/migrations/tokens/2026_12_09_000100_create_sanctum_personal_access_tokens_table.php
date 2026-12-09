<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

/*
 * Sanctum's token table, for an application that never published Sanctum's own migration.
 *
 * Sanctum 4 only publishes its migration (`php artisan install:api`, or
 * `vendor:publish --tag=sanctum-migrations`), so a fresh application has no
 * `personal_access_tokens` table and every token this package issues fails. This creates it with
 * Sanctum's own columns when it is missing, and does nothing when it exists: Sanctum's migration is
 * published under a new timestamp, so it cannot share this file's name, and both will be recorded.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (config('laranail.authkit.tokens.driver', 'sanctum') !== 'sanctum' || Schema::hasTable('personal_access_tokens')) {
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
     * `down()` drops them. The `migrations` table records which ran, as the two-factor migration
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
        if (! Schema::hasTable('migrations')) {
            return false;
        }

        // By name, as published: the timestamp prefix changes on publish. Not this file, whose name
        // would otherwise match on drivers where `_` is a wildcard.
        return DB::table('migrations')
            ->where('migration', 'like', '%create_personal_access_tokens_table')
            ->where('migration', '!=', '2026_12_09_000100_create_sanctum_personal_access_tokens_table')
            ->exists();
    }
};
