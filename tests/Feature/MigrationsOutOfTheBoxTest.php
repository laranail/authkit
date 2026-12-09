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

it('hands every migration directory to the migrator', function (): void {
    $directories = glob(dirname(__DIR__, 2) . '/database/migrations/*', GLOB_ONLYDIR);
    $files = glob(dirname(__DIR__, 2) . '/database/migrations/*/*.php');

    // Non-vacuity, and a ceiling: a directory added later must be loaded too, or this fails.
    expect($directories)->toHaveCount(7)
        ->and($files)->toHaveCount(8)
        ->and(authKitMigrationPaths())->toEqualCanonicalizing(array_map('realpath', $directories));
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
        expect($ran)->toContain(basename($file, '.php'));
    }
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

it('creates no Sanctum table for another token driver', function (): void {
    withoutSanctumMigration(function (): void {
        config(['laranail.authkit.tokens.driver' => 'passport']);

        sanctumFallbackMigration()->up();

        expect(Schema::hasTable('personal_access_tokens'))->toBeFalse();
    });
});
