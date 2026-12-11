<?php

declare(strict_types=1);

/**
 * The migration standard in docs/architecture.md, section "Migrations". Each assertion names the
 * rule it holds.
 */
function authKitMigrationFiles(): array
{
    $files = glob(dirname(__DIR__, 2) . '/database/migrations/*/*.php');

    // Assert the size of what was inspected: a glob that stops matching must fail, not report clean.
    // 11 files in 9 directories, measured 2026-12-10 with `ls database/migrations/*/*.php`.
    expect($files)->toHaveCount(11)
        ->and(glob(dirname(__DIR__, 2) . '/database/migrations/*', GLOB_ONLYDIR))->toHaveCount(9);

    return $files;
}

/** The code of a migration with its comments removed, so a guard named only in prose does not count. */
function authKitMigrationCode(string $file): string
{
    $code = '';

    foreach (token_get_all((string) file_get_contents($file)) as $token) {
        if (is_array($token) && in_array($token[0], [T_COMMENT, T_DOC_COMMENT], true)) {
            continue;
        }

        $code .= is_array($token) ? $token[1] : $token;
    }

    return $code;
}

it('names every migration with a date prefix, or the skeleton\'s own prefix', function (): void {
    foreach (authKitMigrationFiles() as $file) {
        expect(basename($file))->toMatch('/^(\d{4}_\d{2}_\d{2}_\d{6}|0001_01_01_00000\d)_[a-z0-9_]+\.php$/');
    }
});

it('keeps one migration in each directory except base, so the directory is the publish tag', function (): void {
    foreach (authKitMigrationFiles() as $file) {
        $directory = basename(dirname($file));

        if ($directory === 'base') {
            continue;
        }

        expect(glob(dirname($file) . '/*.php'))->toHaveCount(1, "{$directory} holds more than one migration");
    }
});

it('publishes base under the skeleton\'s own file names, and nothing else under them', function (): void {
    $names = [];

    foreach (authKitMigrationFiles() as $file) {
        $names[basename(dirname($file))][] = basename($file);
    }

    expect($names['base'])->toBe([
        '0001_01_01_000000_create_users_table.php',
        '0001_01_01_000001_create_cache_table.php',
        '0001_01_01_000002_create_jobs_table.php',
    ]);

    foreach ($names as $directory => $files) {
        if ($directory !== 'base') {
            expect(array_filter($files, static fn (string $name): bool => str_starts_with($name, '0001_01_01')))->toBe([]);
        }
    }
});

it('makes every migration safe to run twice, by checking before it creates or adds', function (): void {
    foreach (authKitMigrationFiles() as $file) {
        expect(authKitMigrationCode($file))->toMatch('/->hasTable\(|->hasColumn\(|Schema::hasTable\(|Schema::hasColumn\(/', basename($file) . ' creates or adds without checking first');
    }
});

it('gives every migration a down()', function (): void {
    foreach (authKitMigrationFiles() as $file) {
        expect(authKitMigrationCode($file))->toContain('function down(');
    }
});
