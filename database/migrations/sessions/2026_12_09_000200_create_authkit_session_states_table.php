<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
        Schema::connection(config('laranail.authkit.sessions.connection'))
            ->create(config('laranail.authkit.sessions.table', 'authkit_session_states'), function (Blueprint $table): void {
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
