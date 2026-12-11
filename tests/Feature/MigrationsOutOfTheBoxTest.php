<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * The provider's migration directories as the migrator holds them, resolved, in this package only.
 *
 * @return list<string>
 */
function authKitMigrationPaths(): array
{
    $root = realpath(dirname(__DIR__, 2) . '/database/migrations');

    return array_values(array_filter(
        array_map(static fn (string $path): string|false => realpath($path), app('migrator')->paths()),
        static fn (string|false $path): bool => $path !== false && str_starts_with($path, $root . DIRECTORY_SEPARATOR),
    ));
}

function sanctumFallbackMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/tokens/2026_12_09_000100_create_sanctum_personal_access_tokens_table.php';
}

/**
 * Run `$test` against an application whose Sanctum migration never ran, then put the harness back.
 *
 * The table is dropped and Sanctum's row forgotten, which is what a fresh application looks like.
 * Restored in `finally` because MySQL and MariaDB commit DDL implicitly, so the test's transaction
 * cannot undo it there and a later test would find no token table.
 */
function withoutSanctumMigration(Closure $test): void
{
    $rows = DB::table('migrations')->where('migration', '2019_12_14_000001_create_personal_access_tokens_table')->get();
    expect($rows)->toHaveCount(1);
    DB::table('migrations')->whereIn('id', $rows->pluck('id'))->delete();
    Schema::dropIfExists('personal_access_tokens');

    try {
        $test();
    } finally {
        config(['laranail.authkit.tokens.driver' => 'sanctum']);
        sanctumFallbackMigration()->up();
        DB::table('migrations')->whereIn('id', $rows->pluck('id'))->delete();
        DB::table('migrations')->insert($rows->map(static fn (object $row): array => (array) $row)->all());
    }
}

/**
 * Directories the provider must NOT hand to the migrator, each with its reason. Every other
 * directory is loaded; a new one is loaded too unless it is listed here.
 *
 * @return array<string, string>
 */
function publishOnlyMigrationDirectories(): array
{
    return [
        // It alters the application's users table for an opt-in feature, so it runs only once the
        // application publishes it (`laranail::authkit-password-change-migrations`).
        // @credential-literal-exempt: a migration directory's name, not a credential
        'password-change' => 'adds password_change_required_at and password_set_at to the users table, opt-in',
        // Same reason: it alters the application's users table (`laranail::authkit-username-migrations`).
        // @credential-literal-exempt: a migration directory's name, not a credential
        'username-change' => 'adds username_set_at to the users table, opt-in',
        // @credential-literal-exempt: a migration directory's name, not a credential
        'base' => 'creates the skeleton\'s users, cache and jobs tables under the skeleton\'s own file names, opt-in',
    ];
}

it('hands every migration directory to the migrator, except the publish-only ones', function (): void {
    $directories = glob(dirname(__DIR__, 2) . '/database/migrations/*', GLOB_ONLYDIR);
    $files = glob(dirname(__DIR__, 2) . '/database/migrations/*/*.php');
    $loaded = array_values(array_filter($directories, static fn (string $dir): bool => ! array_key_exists(basename($dir), publishOnlyMigrationDirectories())));

    // Non-vacuity, and a ceiling: a directory added later must be loaded too, or this fails.
    expect($directories)->toHaveCount(7)
        ->and($files)->toHaveCount(9)
        ->and($loaded)->toHaveCount(4)
        ->and(authKitMigrationPaths())->toEqualCanonicalizing(array_map('realpath', $loaded));

    // A stale exemption fails rather than quietly covering a directory that no longer exists.
    foreach (array_keys(publishOnlyMigrationDirectories()) as $exempt) {
        expect(is_dir(dirname(__DIR__, 2) . "/database/migrations/{$exempt}"))->toBeTrue("{$exempt} is exempted but does not exist");
    }
});

it('creates every table and column with a plain migrate, the package paths unlisted', function (): void {
    // tests/TestCase.php lists none of this package's directories, so these exist only because
    // the provider loaded them -- which is what `php artisan migrate` sees in an application.
    foreach (['authkit_account_lockouts', 'authkit_one_time_codes', 'passkeys', 'authkit_login_attempts', 'personal_access_tokens'] as $table) {
        expect(Schema::hasTable($table))->toBeTrue("{$table} was not created");
    }

    expect(Schema::hasColumns('users', ['two_factor_method', 'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at']))->toBeTrue();

    $ran = DB::table('migrations')->pluck('migration')->all();
    foreach (glob(dirname(__DIR__, 2) . '/database/migrations/*/*.php') as $file) {
        if (array_key_exists(basename(dirname($file)), publishOnlyMigrationDirectories())) {
            // Publish-only: a plain migrate must leave it unrun and the column absent.
            expect($ran)->not->toContain(basename($file, '.php'));

            continue;
        }

        expect($ran)->toContain(basename($file, '.php'));
    }

    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeFalse()
        ->and(Schema::hasColumn('users', 'password_set_at'))->toBeFalse()
        ->and(Schema::hasColumn('users', 'username_set_at'))->toBeFalse();
});

it('creates Sanctum\'s token table where the application has none, and drops it on rollback', function (): void {
    withoutSanctumMigration(function (): void {
        $migration = sanctumFallbackMigration();
        $migration->up();

        expect(Schema::hasColumns('personal_access_tokens', [
            'id', 'tokenable_type', 'tokenable_id', 'name', 'token', 'abilities', 'last_used_at', 'expires_at', 'created_at', 'updated_at',
        ]))->toBeTrue();

        // Sanctum's own model works on it: a token can be minted and read back.
        $token = User::factory()->create()->createToken('phone');
        expect(DB::table('personal_access_tokens')->where('id', $token->accessToken->getKey())->exists())->toBeTrue();

        $migration->down();
        expect(Schema::hasTable('personal_access_tokens'))->toBeFalse();
    });
});

it('leaves Sanctum\'s own table, and the tokens in it, alone in both directions', function (string $published): void {
    $user = User::factory()->create();
    $user->createToken('laptop');
    $before = DB::table('personal_access_tokens')->count();
    expect($before)->toBe(1);

    // `install:api` and `vendor:publish` give Sanctum's file a new timestamp; the name is what stays.
    DB::table('migrations')
        ->where('migration', '2019_12_14_000001_create_personal_access_tokens_table')
        ->update(['migration' => $published]);
    // Read the row back rather than counting the update: MySQL and MariaDB report rows changed, not
    // rows matched, so renaming a row to the name it already has reports 0.
    expect(DB::table('migrations')->where('migration', $published)->count())->toBe(1);

    try {
        $migration = sanctumFallbackMigration();
        $migration->up();
        $migration->down();

        expect(Schema::hasTable('personal_access_tokens'))->toBeTrue()
            ->and(DB::table('personal_access_tokens')->count())->toBe($before);
    } finally {
        DB::table('migrations')->where('migration', $published)->update(['migration' => '2019_12_14_000001_create_personal_access_tokens_table']);
    }
})->with([
    'as shipped'   => ['2019_12_14_000001_create_personal_access_tokens_table'],
    'as published' => ['2026_05_01_120000_create_personal_access_tokens_table'],
]);

it('creates the token table whatever the configured driver is', function (): void {
    // Replaces 'creates no Sanctum table for another token driver', which asserted the opposite and
    // was removed on the owner's word (2026-12-11).
    //
    // A migration runs once, and it read the driver at the moment it happened to run, so the setting
    // of that day decided whether the table would ever exist. An application that migrated under
    // `passport` and later moved to `sanctum` had no table and no migration left to create one, and
    // every token it issued failed. The cost of creating it anyway is one empty table in an
    // application that issues no Sanctum token.
    withoutSanctumMigration(function (): void {
        config(['laranail.authkit.tokens.driver' => 'passport']);

        sanctumFallbackMigration()->up();

        expect(Schema::hasTable('personal_access_tokens'))->toBeTrue()
            // Sanctum's own columns, so a later switch to sanctum finds the table it expects.
            ->and(Schema::hasColumns('personal_access_tokens', ['tokenable_type', 'tokenable_id', 'token', 'abilities', 'expires_at']))->toBeTrue();
    });
});

it('still creates nothing when the table is already there, whatever the driver', function (): void {
    // The existence check is the only thing standing between this migration and an application that
    // owns the table itself, so removing the driver gate must not have made it unconditional.
    expect(Schema::hasTable('personal_access_tokens'))->toBeTrue();

    config(['laranail.authkit.tokens.driver' => 'passport']);

    $before = Schema::getColumnListing('personal_access_tokens');

    sanctumFallbackMigration()->up();

    expect(Schema::getColumnListing('personal_access_tokens'))->toBe($before);
});
