<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

/**
 * The harness stands in for an application that published the package's two-factor migration.
 *
 * The package's own path cannot be loaded by the suite: it adds `two_factor_secret`,
 * `two_factor_recovery_codes` and `two_factor_confirmed_at`, and so does Fortify's migration, which
 * the suite loads -- running both fails with `duplicate column name: two_factor_secret`. So the
 * three shared columns come from Fortify here and this adds the fourth, which is the package's own.
 *
 * It must match what the package ships exactly, and `TwoFactorMigrationTest` asserts that it does
 * by driving the real migration file on a scratch table. Until this migration existed, four test
 * files each added the column in a `beforeEach` as an unbounded string -- DDL inside a test, which
 * MySQL implicitly commits, so it also leaked between cases on that driver.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->string('two_factor_method', 20)->default('none');
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->dropColumn('two_factor_method');
        });
    }
};
