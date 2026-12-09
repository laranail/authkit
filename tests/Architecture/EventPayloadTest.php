<?php

declare(strict_types=1);

it('keeps every public lifecycle event immutable and free of credential-bearing objects', function (): void {
    $files = glob(dirname(__DIR__, 2) . '/src/Events/*.php');

    // A floor, not just "not empty": if the glob ever stops matching, this guard would
    // report a clean result having inspected nothing.
    expect($files)->toHaveCount(23);

    foreach ($files as $file) {
        $class = new ReflectionClass('Simtabi\\Laranail\\AuthKit\\Events\\' . basename($file, '.php'));
        expect($class->isReadOnly())->toBeTrue();

        foreach ($class->getProperties(ReflectionProperty::IS_PUBLIC) as $property) {
            expect($property->getType())->toBeInstanceOf(ReflectionNamedType::class);
            // Immutable scalars and arrays only. The teeth of this guard are the two lines
            // around it: a property typed as any object fails here, and a credential-bearing
            // name fails below. `int` admits nothing an object could hide in.
            expect($property->getType()->getName())->toBeIn(['string', 'bool', 'int', 'array']);
            expect($property->getName())->not->toBeIn(['password', 'token', 'secret', 'recoveryCodes', 'request', 'user', 'client']);
        }
    }
});
