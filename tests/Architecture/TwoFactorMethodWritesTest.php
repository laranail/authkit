<?php

declare(strict_types=1);

/**
 * The stored method is a plain string column, so the enum is the only allow-list left.
 *
 * It used to be `enum('none','totp')` in the database as well, which this release relaxes because
 * a column type that cannot be altered on PostgreSQL is not one this package can ship. That removed
 * a check, so this replaces it: every write of `two_factor_method` under src/ must name a
 * `TwoFactorMethod` case rather than a literal, and the value written is then a case by
 * construction.
 */
it('writes the two-factor method only through its enum', function (): void {
    $files = array_filter(
        iterator_to_array(new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src'))),
        static fn (SplFileInfo $file): bool => $file->getExtension() === 'php',
    );

    // Assert the size of what was inspected: a glob that stops matching must fail, not report clean.
    // 241 files, measured 2026-12-28 with `find src -name '*.php' | wc -l` after adding RequireTokenAbility.
    expect($files)->toHaveCount(241);

    $literals = [];
    $writes = 0;

    foreach ($files as $file) {
        foreach (file($file->getPathname()) as $number => $line) {
            if (! str_contains($line, "'two_factor_method'") || ! str_contains($line, '=>')) {
                continue;
            }

            $writes++;

            // The predicate is "the value is not a string literal", not "the line mentions the
            // enum". The first draft demanded the token, which failed a value computed from the
            // enum -- `$enrolled->value` in `confirmLocked()` is type-safe and was rejected. A
            // guard that forces code to be written a particular way rather than correctly ends up
            // changed to let the code through, which is the wrong half to give way.
            if (preg_match('/\x27two_factor_method\x27\s*=>\s*\x27/', $line) === 1) {
                $literals[] = $file->getFilename() . ':' . ($number + 1) . ' ' . trim($line);
            }
        }
    }

    // And that it found the writes it exists to check, so a renamed column cannot pass vacuously.
    expect($writes)->toBeGreaterThanOrEqual(3)
        ->and($literals)->toBe([]);
});
