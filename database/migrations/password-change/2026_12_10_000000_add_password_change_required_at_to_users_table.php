<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;

/**
 * Add the flag that forces a password change, on the table of authkit's user model.
 *
 * Publish-only: the provider never hands this directory to the migrator, so installing or upgrading
 * the package changes no application table on its own. Publish it with
 * `php artisan vendor:publish --tag=laranail::authkit-password-change-migrations`. Until it runs,
 * no account can be flagged and none is treated as flagged.
 *
 * A nullable timestamp, not a boolean: when the change was required is what an administrator asks
 * first. Added only when absent, so running this twice is safe.
 */
return new class extends Migration
{
    private const COLUMN = 'password_change_required_at';

    public function up(): void
    {
        $user = $this->userModel();

        if (Schema::connection($user->getConnectionName())->hasColumn($user->getTable(), self::COLUMN)) {
            return;
        }

        Schema::connection($user->getConnectionName())->table($user->getTable(), function (Blueprint $table): void {
            $table->timestamp(self::COLUMN)->nullable();
        });
    }

    public function down(): void
    {
        $user = $this->userModel();

        if (! Schema::connection($user->getConnectionName())->hasColumn($user->getTable(), self::COLUMN)) {
            return;
        }

        Schema::connection($user->getConnectionName())->table($user->getTable(), function (Blueprint $table): void {
            $table->dropColumn(self::COLUMN);
        });
    }

    private function userModel(): Model
    {
        $model = UserModelResolver::resolve();
        $instance = new $model;

        if (! $instance instanceof Model) {
            throw new LogicException(sprintf('[%s] is not an Eloquent model.', $model));
        }

        return $instance;
    }
};
