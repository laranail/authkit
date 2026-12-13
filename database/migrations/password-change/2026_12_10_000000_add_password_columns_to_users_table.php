<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/**
 * Add the two password columns, on the table of authkit's user model.
 *
 * @deprecated since 0.4.0, removable no earlier than 0.5.0. laranail/password-history keeps both facts in
 *             its own `password_states` row, reached through `$user->passwordState()`, so nothing is added
 *             to the application's table: install that package and run `php artisan migrate`. This stays
 *             publishable, and authkit keeps reading and writing the two columns where the package is not
 *             installed, so an application that already ran it is unaffected. Moving what the columns hold
 *             into the state row is in docs/upgrading.md.
 *
 * `password_change_required_at` is the flag that forces a password change: a nullable timestamp, not
 * a boolean, because when the change was required is what an administrator asks first.
 *
 * `password_set_at` records when the account last chose its own password. An account a provider
 * created holds a random password nobody knows, and the column alone cannot tell it from a chosen
 * one. This answers that, so the last provider can be unlinked safely and a page can offer "Set a
 * password" rather than "Change password". Accounts that existed before it hold null until they next
 * choose a password.
 *
 * Publish-only: the provider never hands this directory to the migrator, so installing or upgrading
 * the package changes no application table on its own. Publish it with
 * `php artisan vendor:publish --tag=laranail::authkit-password-change-migrations`. Until it runs, no
 * account can be flagged and none is treated as flagged, and whether a password was chosen is
 * unknown, which callers treat as they did before.
 *
 * Each column is added only when absent, so running this twice is safe, and so is running it on an
 * application that already published the two migrations this one replaces (0.2.1 added the first
 * column, 0.3.0 the second): it finds both columns and changes nothing.
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.password_change')] class extends Migration
{
    private const array COLUMNS = ['password_change_required_at', 'password_set_at'];

    public function up(): void
    {
        $user = $this->userModel();
        $schema = Schema::connection($user->getConnectionName());

        $missing = array_filter(self::COLUMNS, fn (string $column): bool => ! $schema->hasColumn($user->getTable(), $column));

        if ($missing === []) {
            return;
        }

        $schema->table($user->getTable(), function (Blueprint $table) use ($missing): void {
            foreach ($missing as $column) {
                $table->timestamp($column)->nullable();
            }
        });
    }

    public function down(): void
    {
        $user = $this->userModel();
        $schema = Schema::connection($user->getConnectionName());

        $present = array_filter(self::COLUMNS, fn (string $column): bool => $schema->hasColumn($user->getTable(), $column));

        if ($present === []) {
            return;
        }

        $schema->table($user->getTable(), function (Blueprint $table) use ($present): void {
            $table->dropColumn(array_values($present));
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
