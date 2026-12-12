<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/**
 * The database cache store's tables, as Laravel's application skeleton creates them.
 *
 * authkit keeps its throttle counters and sign-in challenges in the application's cache, so an
 * application on `CACHE_STORE=database` needs these. Publish-only, under the skeleton's own file
 * name, and each table is created only when absent; see the users migration beside it.
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.base_cache')] class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('cache')) {
            Schema::create('cache', function (Blueprint $table): void {
                $table->string('key')->primary();
                $table->mediumText('value');
                $table->bigInteger('expiration')->index();
            });
        }

        if (! Schema::hasTable('cache_locks')) {
            Schema::create('cache_locks', function (Blueprint $table): void {
                $table->string('key')->primary();
                $table->string('owner');
                $table->bigInteger('expiration')->index();
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('cache_locks');
        Schema::dropIfExists('cache');
    }
};
