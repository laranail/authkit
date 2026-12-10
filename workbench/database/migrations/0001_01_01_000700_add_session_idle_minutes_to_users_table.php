<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

/**
 * The column an application names in `laranail.authkit.sessions.idle_lock_attribute`: the account's own
 * idle lock, in minutes.
 *
 * The package does not own the users table, so it ships no migration for this; the harness stands
 * in for the application, as it does for `username` and `phone`.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->unsignedSmallInteger('session_idle_minutes')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->dropColumn('session_idle_minutes');
        });
    }
};
