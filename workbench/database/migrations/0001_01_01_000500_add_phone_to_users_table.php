<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

/**
 * The SMS destination column lives in the workbench, not in the package.
 *
 * AuthKit does not own the users table, so it ships no migration for a phone column any more than
 * it does for the username column beside this one -- the application owns it, its validation and
 * its uniqueness. The harness stands in for that application, which is also what keeps the package
 * honest: if the package ever started creating this column, the suite would stop being evidence
 * that it does not.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->string('phone')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->dropColumn('phone');
        });
    }
};
