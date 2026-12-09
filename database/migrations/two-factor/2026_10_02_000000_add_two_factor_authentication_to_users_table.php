<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table(config('laranail.authkit.two_factor.table', 'users'), function (Blueprint $table): void {
            // A string, not an enum. `$table->enum()` compiles to a CHECK constraint on PostgreSQL
            // and SQLite and to a native ENUM on MySQL and MariaDB, so adding a method later means
            // altering the application's own users table through three different mechanisms -- and
            // on PostgreSQL `enum(...)->change()` does not work at all: `compileChange()`
            // interpolates the column's type into `alter column ... type ...`, and for an enum that
            // type string is `varchar(255) check (...)`, which is a syntax error there.
            //
            // The allow-list is `Enums\TwoFactorMethod`, which is where every write goes through.
            $table->string('two_factor_method', 20)->default('none');
            $table->text('two_factor_secret')->nullable();
            $table->text('two_factor_recovery_codes')->nullable();
            $table->timestamp('two_factor_confirmed_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table(config('laranail.authkit.two_factor.table', 'users'), function (Blueprint $table): void {
            $table->dropColumn([
                'two_factor_method', 'two_factor_secret', 'two_factor_recovery_codes',
                'two_factor_confirmed_at',
            ]);
        });
    }
};
