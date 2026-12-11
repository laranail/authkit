<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
        $connection = config('laranail.authkit.sessions.connection');
        $name = config('laranail.authkit.sessions.table', 'authkit_session_states');

        // Created only when absent, so running this twice, or on a database that has the table, is safe.
        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)
            ->create($name, function (Blueprint $table): void {
                // Digests only: a SHA-256 of the token or session, and of the account. No token,
                // session id or user id is stored here.
                $table->string('credential_key', 64)->primary();
                $table->string('account_key', 64)->index();
                $table->unsignedBigInteger('started_at');
                $table->unsignedBigInteger('last_active_at');
                $table->unsignedBigInteger('locked_at')->nullable();
            });
    }

    public function down(): void
    {
        Schema::connection(config('laranail.authkit.sessions.connection'))
            ->dropIfExists(config('laranail.authkit.sessions.table', 'authkit_session_states'));
    }
};
