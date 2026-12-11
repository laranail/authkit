<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;

/*
 * One consolidated create. laranail/otp shipped this as a create plus an upgrade step that added
 * `attempts` behind a Schema::hasColumn guard, because its table was already deployed; authkit has
 * never shipped this table, so that guard would be dead code here. The column order is kept
 * identical to otp's final shape, so a schema dump taken against an application that is coming off
 * that package diffs empty.
 */
return new class extends Migration
{
    public function up(): void
    {
        $connection = config('laranail.authkit.one_time_codes.connection');
        $name = config('laranail.authkit.one_time_codes.table', 'authkit_one_time_codes');

        // Created only when absent, so running this twice, or on a database that has the table, is safe.
        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)
            ->create($name, function (Blueprint $table): void {
                $table->id();

                // Opaque to this table: the caller decides what an identifier is, and authkit's own
                // callers pass a keyed digest rather than an address or a phone number.
                $table->string('identifier')->index();

                // A 64-character hex HMAC of the identifier and the code, keyed with app.key.
                // Never the code itself, and not reversible into it.
                $table->string('token');

                // The per-code attempt budget. Without it a six-digit code is found by guessing.
                $table->unsignedSmallInteger('attempts')->default(0);

                $table->timestamp('expires_at')->index();
                $table->timestamps();

                // The indexes are left unnamed on purpose: the table name is configurable, and an
                // explicitly named index would collide the moment two connections configure the
                // same override.
            });
    }

    public function down(): void
    {
        Schema::connection(config('laranail.authkit.one_time_codes.connection'))
            ->dropIfExists(config('laranail.authkit.one_time_codes.table', 'authkit_one_time_codes'));
    }
};
