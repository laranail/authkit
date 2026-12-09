<?php

declare(strict_types=1);

/**
 * The local database containers and CI's database matrix name the same servers, so a leg that
 * passes locally passes against the version CI runs. Read from both files, never from a list here.
 */
function imagesIn(string $path): array
{
    preg_match_all('/^\s+image:\s*([a-z0-9._\/-]+:[a-z0-9._-]+)\s*$/mi', (string) file_get_contents($path), $matches);
    $images = $matches[1];
    sort($images);

    return $images;
}

it('runs locally the database servers CI runs', function (): void {
    $root = dirname(__DIR__, 2);
    $local = imagesIn($root . '/compose.yml');
    $ci = imagesIn($root . '/.github/workflows/tests.yml');

    // Non-vacuity: three servers each side, so a pattern that stops matching cannot pass as agreement.
    expect($local)->toHaveCount(3)
        ->and($ci)->toHaveCount(3)
        ->and($local)->toBe($ci);
});

it('publishes the local databases away from the default ports', function (): void {
    preg_match_all('/"(\d+):(3306|5432)"/', (string) file_get_contents(dirname(__DIR__, 2) . '/compose.yml'), $matches);

    expect($matches[1])->toHaveCount(3)
        ->and(array_intersect($matches[1], ['3306', '5432']))->toBe([])
        ->and(array_unique($matches[1]))->toHaveCount(3);
});
