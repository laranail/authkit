<?php

declare(strict_types=1);

/**
 * A password argument must not reach a stack trace, which an application may log or send to an
 * error tracker.
 */
it('marks every password parameter as sensitive', function (): void {
    $source = dirname(__DIR__, 2) . '/src';
    $checked = 0;
    $unmarked = [];

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($source, FilesystemIterator::SKIP_DOTS)) as $file) {
        if ($file->getExtension() !== 'php') {
            continue;
        }

        $class = 'Simtabi\\Laranail\\AuthKit\\' . str_replace([$source . '/', '.php', '/'], ['', '', '\\'], $file->getPathname());

        if (! class_exists($class) && ! trait_exists($class)) {
            continue;
        }

        foreach ((new ReflectionClass($class))->getMethods() as $method) {
            if ($method->getFileName() !== $file->getPathname() || $method->isAbstract()) {
                continue;
            }

            foreach ($method->getParameters() as $parameter) {
                if (! in_array($parameter->getName(), ['password', 'currentPassword'], true)) {
                    continue;
                }

                $checked++;

                if ($parameter->getAttributes(SensitiveParameter::class) === []) {
                    $unmarked[] = $class . '::' . $method->getName();
                }
            }
        }
    }

    // The size of what was inspected: a walk that stops finding parameters must fail.
    expect($checked)->toBeGreaterThanOrEqual(8)
        ->and($unmarked)->toBe([]);
});
