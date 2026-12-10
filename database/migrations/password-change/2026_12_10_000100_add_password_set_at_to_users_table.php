<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;

/**
 * Record when the account last chose its own password, on the table of authkit's user model.
 *
 * An account a provider created holds a random password nobody knows, and the column alone cannot
 * tell it from a chosen one. This answers that, so the last provider can be unlinked safely and a
 * page can offer "Set a password" rather than "Change password".
 *
 * Publish-only, under the same tag as the forced-change flag: the provider never hands this
 * directory to the migrator, so installing or upgrading the package changes no application table on
 * its own. `php artisan vendor:publish --tag=laranail::authkit-password-change-migrations`. Until it
 * runs, whether a password was chosen is unknown, and callers treat unknown as they did before.
 * Accounts that existed before it hold null until they next choose a password.
 *
 * Added only when absent, so running this twice is safe.
 */
return new class extends Migration
{
    private const COLUMN = 'password_set_at';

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
