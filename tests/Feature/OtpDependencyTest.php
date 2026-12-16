<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Simtabi\Laranail\Otp\Contracts\Otp;
use Simtabi\Laranail\AuthKit\Models\OneTimeCode;

/**
 * laranail/otp is a dependency and boots beside authkit without taking anything of authkit's.
 * Nothing is delegated yet: authkit's own codes still use authkit's own table and settings.
 */
it('boots the otp package beside authkit', function (): void {
    expect(app()->bound(Otp::class))->toBeTrue()
        ->and(config('laranail.otp.length'))->not->toBeNull()
        ->and(app(Otp::class)->apps()->has('google-authenticator'))->toBeTrue();
});

it('keeps the two code tables apart until codes are delegated', function (): void {
    expect((new OneTimeCode)->getTable())->toBe('authkit_one_time_codes')
        ->and(config('laranail.otp.table'))->toBe('otps')
        ->and(Schema::hasTable('authkit_one_time_codes'))->toBeTrue();
});

it('does not replace authkit configuration or its settings', function (): void {
    expect(config('laranail.authkit.one_time_codes.length'))->toBe(6)
        ->and(config('laranail.authkit.one_time_codes.table'))->toBe('authkit_one_time_codes');
});

it('registers no route middleware alias or command that authkit also uses', function (): void {
    $otp = array_filter(array_keys(app('router')->getMiddleware()), static fn (string $name): bool => str_starts_with($name, 'laranail-otp'));
    $clash = array_filter(array_keys(Artisan::all()), static fn (string $name): bool => str_starts_with($name, 'laranail::otp.') && str_starts_with($name, 'laranail::authkit'));

    expect(array_values($otp))->toBe(['laranail-otp-expose', 'laranail-otp-mode'])
        ->and($clash)->toBe([]);
});
