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
    // 9 files in 7 directories, measured 2027-01-01 with `ls database/migrations/*/*.php`.
    expect($files)->toHaveCount(10)
        ->and(glob(dirname(__DIR__, 2) . '/database/migrations/*', GLOB_ONLYDIR))->toHaveCount(8);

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

it('marks every rollback that destroys something, so the guard reaches a published copy', function (): void {
    $destructive = [];
    $unguarded = [];

    foreach (authKitMigrationFiles() as $file) {
        $code = authKitMigrationCode($file);
        $position = strpos($code, 'function down(');
        $down = $position === false ? '' : substr($code, $position);

        if (! preg_match('/dropColumn\(|dropIfExists\(|->drop\(|dropConfigured\(/', $down)) {
            continue;
        }

        $destructive[] = basename($file);

        // The guard is a listener (laranail/package-tools' GuardMigrations) that finds the migration by where it
        // lives, and finds a copy the application published only by this attribute. A destructive migration
        // without it is guarded in the package and silently unguarded the moment it is published.
        if (! preg_match("/new #\\[Destructive\\(consequence: 'laranail\\/authkit::guard\\.consequences\\.[a-z_]+'\\)\\] class extends Migration/", $code)) {
            // Named rather than asserted one by one, so a failure lists every file at once. A
            // message passed to toContain() would be read as a second needle, not as a message.
            $unguarded[] = basename($file);
        }

        // A migration calls no guard of its own any more; the deprecated class exists for copies published
        // before 0.4.0, which are the application's files and are not edited here.
        if (str_contains($code, 'RollbackGuard')) {
            $unguarded[] = basename($file) . ' still names RollbackGuard';
        }
    }

    // Non-vacuity: 9 of the 10 migrations destroy something on rollback. The eighth is the two-factor
    // upgrade, whose down() does nothing, so a pattern that stopped matching must fail here.
    expect($destructive)->toHaveCount(9)
        ->and($unguarded)->toBe([]);
});

it('reads the migration ledger through the framework, not a table it names itself', function (): void {
    $readers = 0;

    foreach (authKitMigrationFiles() as $file) {
        $code = authKitMigrationCode($file);

        if (! str_contains($code, 'migration.repository')) {
            // A migration that does not need the ledger must not query one either.
            expect($code)->not->toMatch('/table\(\s*\x27migrations\x27/', basename($file) . ' queries a ledger table it names itself');

            continue;
        }

        $readers++;

        // The table name and the connection belong to the application (database.migrations), so a
        // query against a literal `migrations` answers "nothing has run" for anyone who moved it --
        // and in both of these migrations that answer drops data that is not theirs.
        expect($code)->not->toMatch('/table\(\s*\x27migrations\x27/')
            ->and($code)->not->toContain("hasTable('migrations')")
            // `_` is a single-character wildcard in SQL LIKE, so the suffix is matched in PHP.
            ->and($code)->not->toContain("'like'");
    }

    expect($readers)->toBe(2);
});

it('keeps authkit\'s own enums and services out of frozen migrations', function (): void {
    $offenders = [];
    $inspected = 0;

    foreach (authKitMigrationFiles() as $file) {
        $code = authKitMigrationCode($file);
        $inspected++;

        // A migration is frozen history: a value renamed or removed in an enum, or a service whose
        // signature changes, must not change what an already-run migration does, nor stop it loading.
        foreach (['Enums\\', 'Services\\', 'Actions\\', 'Models\\'] as $namespace) {
            if (str_contains($code, $namespace)) {
                $offenders[] = basename($file) . ' uses ' . $namespace;
            }
        }

        preg_match_all('/use Simtabi\\\\Laranail\\\\AuthKit\\\\([A-Za-z\\\\]+);/', (string) file_get_contents($file), $matches);

        foreach ($matches[1] as $imported) {
            // The one seam a migration may use, small and deliberately stable. The guard is no longer a seam:
            // it is a listener, and the attribute that names a consequence comes from laranail/package-tools.
            if (! in_array($imported, ['Support\\UserModelResolver'], true)) {
                $offenders[] = basename($file) . ' imports ' . $imported;
            }
        }
    }

    expect($inspected)->toBe(10)
        ->and($offenders)->toBe([]);
});
