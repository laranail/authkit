<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/**
 * Add `username_set_at`, on the table of authkit's user model.
 *
 * When the account last chose its own handle. A nullable timestamp, not a counter: what a cooldown
 * and an account page both ask is *when*, and a count cannot answer either. Accounts that existed
 * before this migration hold null until they next change their username, which `changeAllowedAt()`
 * reads as "may change now" -- the permissive answer, because the column cannot distinguish an
 * account that has never changed its handle from one whose change nobody recorded.
 *
 * `username` itself is **not** here. This package does not own the users table, so it ships no
 * migration that adds an identifier column to one; the base table
 * (`laranail::authkit-base-migrations`) declares it for a new application, and an existing
 * application adds it itself. See docs/login.md.
 *
 * Publish-only: the provider never hands this directory to the migrator, so installing or upgrading
 * the package changes no application table on its own. Publish it with
 * `php artisan vendor:publish --tag=laranail::authkit-username-migrations`. Until it runs, the
 * cooldown has nothing to read and permits every change, and `usernames.history` still works --
 * history lives in authkit's own table, which `php artisan migrate` creates.
 *
 * The column is added only when absent, so running this twice is safe.
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.username_change')] class extends Migration
{
    private const array COLUMNS = ['username_set_at'];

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
