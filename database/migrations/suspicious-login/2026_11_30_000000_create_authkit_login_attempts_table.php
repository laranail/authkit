<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
        $connection = config('laranail.authkit.suspicious_login.connection');
        $name = config('laranail.authkit.suspicious_login.table', 'authkit_login_attempts');

        // Created only when absent, so running this twice, or on a database that has the table, is safe.
        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)
            ->create($name, function (Blueprint $table): void {
                $table->id();

                // The same digest lockout keys its counter on, so both features agree on what
                // "the same account" is across IPs, identifier aliases and Eloquent guards.
                $table->string('account_key', 64);
                $table->string('guard', 64);

                // Keyed SHA-256 digests of the address and the client string, never the values.
                // Every signal needs equality only, which a digest supports, so retaining the
                // originals would add disclosure without adding capability.
                $table->string('ip_hash', 64)->nullable();
                $table->string('device_hash', 64)->nullable();

                $table->boolean('successful');
                $table->unsignedSmallInteger('risk_score')->default(0);
                $table->json('reasons')->nullable();

                // A Unix timestamp rather than a datetime, matching the lockout table, so the
                // comparisons behave identically on every supported driver.
                $table->unsignedBigInteger('occurred_at');

                $table->index(['account_key', 'successful'], 'authkit_login_attempts_account_successful');
                $table->index(['account_key', 'occurred_at'], 'authkit_login_attempts_account_occurred');
                $table->index('occurred_at', 'authkit_login_attempts_occurred');
            });
    }

    public function down(): void
    {
        Schema::connection(config('laranail.authkit.suspicious_login.connection'))
            ->dropIfExists(config('laranail.authkit.suspicious_login.table', 'authkit_login_attempts'));
    }
};
