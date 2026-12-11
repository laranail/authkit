<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

/**
 * The users, password-reset and sessions tables, as Laravel's application skeleton creates them.
 *
 * Publish-only, and published under the skeleton's own file name so that it takes the place of the
 * skeleton's file instead of sitting beside it: the migrator keys migrations by name, so an
 * application that already ran the skeleton's migration sees this one as done. Each table is created
 * only when absent, so a database that already holds any of them is left exactly as it is.
 * `php artisan laranail::authkit.install-base` does the publishing, and lists what it replaces first.
 *
 * This is the base table `Simtabi\Laranail\AuthKit\Models\User` reads. The columns authkit's own
 * features add (two-factor, a forced password change) come from their own migrations, on top of it.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('users')) {
            Schema::create('users', function (Blueprint $table): void {
                $table->id();
                $table->string('name');
                $table->string('email')->unique();
                $table->timestamp('email_verified_at')->nullable();
                $table->string('password');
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
