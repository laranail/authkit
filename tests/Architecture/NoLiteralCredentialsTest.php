<?php

declare(strict_types=1);

use Simtabi\Laranail\Package\Tools\Testing\AssertsNoLiteralCredentials;

uses(AssertsNoLiteralCredentials::class);

/**
 * The package's shipped factory is scanned alongside the suite and the workbench's: laranail/otp
 * scanned its own, and leaving it out here would quietly reduce what the guard covers.
 *
 * The floors are re-derived, not inherited -- 56 files are inspected as of 2026-12-08.
 */
it('keeps literal credentials out of the tests', function (): void {
    $this->assertNoLiteralCredentialsIn([
        dirname(__DIR__),
        dirname(__DIR__, 2) . '/workbench/database/factories',
        dirname(__DIR__, 2) . '/database/factories',
    ], minFiles: 50);
    expect(true)->toBeTrue();
});

it('names every generated credential with a single word', function (): void {
    $this->assertCredentialPurposesAreWordsIn([
        dirname(__DIR__),
        dirname(__DIR__, 2) . '/workbench/database/factories',
        dirname(__DIR__, 2) . '/database/factories',
    ], minFiles: 50);
    expect(true)->toBeTrue();
});
