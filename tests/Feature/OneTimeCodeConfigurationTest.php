<?php

declare(strict_types=1);

use Simtabi\Laranail\AuthKit\Models\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;

/**
 * Settings handling, including laranail/otp's F-001 findings.
 *
 * Validation is the service's, and lazy: the shipped config deliberately leaves these four values
 * uncast so an invalid one reaches the check instead of being coerced past it. Separated from
 * OneTimeCodeHardeningTest the way AccountLockoutConfigurationTest is from AccountLockoutTest.
 */
it('accepts numeric settings that arrive as strings, as .env values do (F-001)', function (): void {
    config([
        'laranail.authkit.one_time_codes.length'           => '8',
        'laranail.authkit.one_time_codes.validity_minutes' => '15',
        'laranail.authkit.one_time_codes.max_attempts'     => '3',
    ]);

    $code = app(OneTimeCodes::class)->generate('ama@example.com');

    expect($code->token)->toHaveLength(8)
        ->and($code->expires_at->diffInMinutes(now(), absolute: true))->toEqualWithDelta(15, 0.1);
});

it('passes env strings through the shipped config for the service to validate (F-001)', function (): void {
    putenv('AUTHKIT_ONE_TIME_CODES_LENGTH=8');
    putenv('AUTHKIT_ONE_TIME_CODES_MAX_ATTEMPTS=3');

    try {
        $shipped = require dirname(__DIR__, 2) . '/config/laranail/authkit.php';
    } finally {
        putenv('AUTHKIT_ONE_TIME_CODES_LENGTH');
        putenv('AUTHKIT_ONE_TIME_CODES_MAX_ATTEMPTS');
    }

    config(['laranail.authkit.one_time_codes' => $shipped['one_time_codes']]);

    expect(app(OneTimeCodes::class)->generate('ama@example.com')->token)->toHaveLength(8)
        ->and($shipped['one_time_codes']['validity_minutes'])->toBe(10);
});

it('rejects a numeric setting with trailing text instead of truncating it (F-001)', function (): void {
    putenv('AUTHKIT_ONE_TIME_CODES_LENGTH=8abc');

    try {
        $shipped = require dirname(__DIR__, 2) . '/config/laranail/authkit.php';
    } finally {
        putenv('AUTHKIT_ONE_TIME_CODES_LENGTH');
    }

    config(['laranail.authkit.one_time_codes' => $shipped['one_time_codes']]);

    // The call, not the resolution: validation moved onto the service with the settings, so it
    // reports an invalid value when something first needs it.
    app(OneTimeCodes::class)->generate('ama@example.com');
})->throws(InvalidArgumentException::class, '[laranail.authkit.one_time_codes.length] must be a positive integer');

it('rejects a setting that is not a positive integer with a clear message (F-001)', function (): void {
    config(['laranail.authkit.one_time_codes.length' => '0']);

    app(OneTimeCodes::class)->generate('ama@example.com');
})->throws(InvalidArgumentException::class, '[laranail.authkit.one_time_codes.length] must be a positive integer');

it('refuses an empty character set', function (): void {
    config(['laranail.authkit.one_time_codes.characters' => '']);

    app(OneTimeCodes::class)->generate('ama@example.com');
})->throws(InvalidArgumentException::class, '[laranail.authkit.one_time_codes.characters] must not be empty');

it('honours a setting changed after the store was resolved', function (): void {
    $codes = app(OneTimeCodes::class);

    expect($codes->generate('ama@example.com')->token)->toHaveLength(6);

    config(['laranail.authkit.one_time_codes.length' => 10]);

    // No forgetInstance, no clearResolvedInstance: that dance is what constructor scalars cost,
    // and laranail/otp's suite needed it at eight call sites.
    expect($codes->generate('kofi@example.com')->token)->toHaveLength(10);
});

it('reads and writes the configured table', function (): void {
    expect(new OneTimeCode()->getTable())->toBe('authkit_one_time_codes');

    config(['laranail.authkit.one_time_codes.table' => 'otps']);

    expect(new OneTimeCode()->getTable())->toBe('otps');
});

it('uses the configured connection, and the default when none is set', function (): void {
    expect(new OneTimeCode()->getConnectionName())->toBeNull();

    config(['laranail.authkit.one_time_codes.connection' => 'testing']);

    expect(new OneTimeCode()->getConnectionName())->toBe('testing');
});
