<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
        $connection = config('laranail.authkit.lockout.connection');
        $name = config('laranail.authkit.lockout.table', 'authkit_account_lockouts');

        // Created only when absent, so running this twice, or on a database that has the table, is safe.
        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)
            ->create($name, function (Blueprint $table): void {
                $table->string('account_key', 64)->primary();
                $table->unsignedInteger('failed_attempts')->default(0);
                $table->unsignedBigInteger('locked_until')->nullable();
            });
    }

    public function down(): void
    {
        Schema::connection(config('laranail.authkit.lockout.connection'))
            ->dropIfExists(config('laranail.authkit.lockout.table', 'authkit_account_lockouts'));
    }
};
