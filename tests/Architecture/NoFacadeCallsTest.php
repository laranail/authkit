<?php

declare(strict_types=1);

use Simtabi\Laranail\Package\Tools\Testing\AssertsNoFacadeCalls;

uses(AssertsNoFacadeCalls::class);

it('keeps service dependencies explicit outside documented framework bridges', function (): void {
    // Re-derived, not inherited: 145 files in src/ as of 2026-12-08.
    $this->assertNoFacadeCallsIn(dirname(__DIR__, 2) . '/src', minFiles: 125);
});
