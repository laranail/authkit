<?php

declare(strict_types=1);

use Simtabi\Laranail\AuthKit\Services;

/**
 * The classes behind a seam. Code that types one of these instead of its interface receives the
 * shipped object even after an application has decorated or replaced the seam, so the decoration
 * silently misses that caller.
 */
const DECORATABLE_SERVICES = [
    Services\AccountLockout::class,
    Services\BrowserSessionService::class,
    Services\EmailChange::class,
    Services\LoginRiskAssessor::class,
    Services\OneTimeCodeLimits::class,
    Services\OneTimeCodes::class,
    Services\SecurityNotices::class,
    Services\Turnstile::class,
    Services\TwoFactorAuthentication::class,
    Services\TwoFactorChallenges::class,
    Services\UserValidationService::class,
    Services\UserPresenter::class,
    Services\PasswordConfirmations::class,
    Services\PasskeyCeremonies::class,
    Services\SessionStates::class,
    Services\AuthKitSettings::class,
    Services\NullSettingsStore::class,
    Services\LaranailSettingsStore::class,
    Services\PasswordNormalizer::class,
    Services\PasswordChangeRequirements::class,
];

/** @return list<string> every named type in a parameter, property or return declaration */
function namedTypes(?ReflectionType $type): array
{
    return match (true) {
        $type instanceof ReflectionNamedType                                              => [ltrim($type->getName(), '?')],
        $type instanceof ReflectionUnionType, $type instanceof ReflectionIntersectionType => array_merge(...array_map(namedTypes(...), $type->getTypes())),
        default                                                                           => [],
    };
}

it('types every caller against a seam, never the class behind it', function (): void {
    $root = dirname(__DIR__, 2) . '/src/';
    $inspected = 0;
    $offenders = [];

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root)) as $file) {
        if ($file->getExtension() !== 'php') {
            continue;
        }

        $class = 'Simtabi\\Laranail\\AuthKit\\' . str_replace(['/', '.php'], ['\\', ''], substr($file->getPathname(), strlen($root)));

        if (! class_exists($class) && ! interface_exists($class) && ! trait_exists($class) && ! enum_exists($class)) {
            continue;
        }

        $inspected++;
        $reflection = new ReflectionClass($class);

        foreach ($reflection->getMethods() as $method) {
            if ($method->getDeclaringClass()->getName() !== $class) {
                continue;
            }

            foreach ([...array_map(static fn (ReflectionParameter $p): ?ReflectionType => $p->getType(), $method->getParameters()), $method->getReturnType()] as $type) {
                foreach (array_intersect(namedTypes($type), DECORATABLE_SERVICES) as $concrete) {
                    $offenders[] = "{$class}::{$method->getName()}() types {$concrete}";
                }
            }
        }

        foreach ($reflection->getProperties() as $property) {
            foreach (array_intersect(namedTypes($property->getType()), DECORATABLE_SERVICES) as $concrete) {
                $offenders[] = "{$class}::\${$property->getName()} types {$concrete}";
            }
        }
    }

    // Assert the size of what was inspected: a path that stops resolving must fail, not report clean.
    expect($inspected)->toBeGreaterThanOrEqual(150)
        ->and($offenders)->toBe([]);
});

it('resolves no seam by its class name outside the provider that binds it', function (): void {
    $files = array_filter(
        iterator_to_array(new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src'))),
        static fn (SplFileInfo $file): bool => $file->getExtension() === 'php',
    );
    expect($files)->not->toBeEmpty();

    $offenders = [];

    foreach ($files as $file) {
        foreach (file($file->getPathname()) as $number => $line) {
            foreach (DECORATABLE_SERVICES as $concrete) {
                $short = substr($concrete, strrpos($concrete, '\\') + 1);

                // `->make(Services\X::class)` and `app(X::class)` hand back the undecorated class.
                if (preg_match('/(->make|\bapp|\bresolve)\(\s*\\\\?(?:[\w\\\\]*\\\\)?' . $short . '::class/', $line) === 1) {
                    $offenders[] = $file->getFilename() . ':' . ($number + 1) . ' ' . trim($line);
                }
            }
        }
    }

    expect($offenders)->toBe([]);
});
