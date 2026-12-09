<?php

declare(strict_types=1);

use Simtabi\Laranail\AuthKit\Enums\PolicySetting;

/**
 * A policy value read straight from config would ignore the settings store, so an administrator's
 * change would silently do nothing on that path. Only `Services\AuthKitSettings` reads them.
 */
function policyReadPattern(): string
{
    $exact = implode('|', array_map(static fn (PolicySetting $s): string => preg_quote($s->value, '/'), PolicySetting::cases()));

    return '/laranail\.authkit\.(?:'
        . '(?:' . $exact . ')[\'"]'                                         // one policy key
        . '|(?:lockout|sessions|passwords|throttles)[\'"]'                 // a whole block, indexed later
        . '|(?:lockout|sessions|passwords|throttles)\.\{'                  // an interpolated key
        . '|throttles\.[a-z0-9_]+\.(?:max_attempts|decay_minutes)[\'"]'   // one throttle's budget
        . ')/';
}

it('reads policy values only through the settings contract', function (): void {
    $root = dirname(__DIR__, 2);
    $files = new RegexIterator(new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/src')), '/\.php$/');
    $allowed = realpath($root . '/src/Services/AuthKitSettings.php');
    $scanned = 0;
    $offenders = [];

    foreach ($files as $file) {
        $scanned++;
        $path = $file->getRealPath();

        if ($path !== $allowed && preg_match(policyReadPattern(), (string) file_get_contents($path)) === 1) {
            $offenders[] = substr($path, strlen($root) + 1);
        }
    }

    expect($scanned)->toBeGreaterThanOrEqual(190)
        // Positive control: the one reader matches the same pattern, so the pattern can match.
        ->and(preg_match(policyReadPattern(), (string) file_get_contents($allowed)))->toBe(1)
        ->and($offenders)->toBe([]);
});

it('reads every policy setting somewhere', function (): void {
    $root = dirname(__DIR__, 2);
    $source = '';

    foreach (new RegexIterator(new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/src')), '/\.php$/') as $file) {
        if (! str_ends_with($file->getPathname(), 'Enums/PolicySetting.php')) {
            $source .= file_get_contents($file->getPathname());
        }
    }

    $unread = array_values(array_filter(
        PolicySetting::cases(),
        static fn (PolicySetting $setting): bool => ! str_contains($source, 'PolicySetting::' . $setting->name),
    ));

    expect(PolicySetting::cases())->toHaveCount(8)
        ->and(array_map(static fn (PolicySetting $s): string => $s->name, $unread))->toBe([]);
});
