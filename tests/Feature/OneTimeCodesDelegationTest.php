<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Simtabi\Laranail\Otp\Models\Otp;
use Simtabi\Laranail\Otp\Codes\Settings;
use Simtabi\Laranail\Otp\Codes\CodeStore;
use Simtabi\Laranail\AuthKit\Models\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;

/**
 * authkit's codes are laranail/otp's code store run over authkit's own table and settings.
 * The stored form is the 0.4.0 form, so a row written before the change still works and a row
 * written now is readable by anything that read the old ones.
 */
function legacyHash(string $identifier, string $token): string
{
    // What 0.4.0 wrote, spelled out here and not borrowed from the code under test.
    return hash_hmac('sha256', $identifier . "\0" . $token, (string) config('app.key'));
}

it('accepts a row written in the 0.4.0 form', function (): void {
    $identifier = 'old-' . bin2hex(random_bytes(4));

    DB::table('authkit_one_time_codes')->insert([
        'identifier' => $identifier,
        'token'      => legacyHash($identifier, '123456'),
        'attempts'   => 0,
        'expires_at' => now()->addMinutes(5),
        'created_at' => now(),
        'updated_at' => now(),
    ]);

    expect(app(OneTimeCodes::class)->validate($identifier, '123 456'))->toBeTrue()
        ->and(DB::table('authkit_one_time_codes')->where('identifier', $identifier)->count())->toBe(0);
});

it('writes the 0.4.0 form', function (): void {
    $identifier = 'new-' . bin2hex(random_bytes(4));
    $code = app(OneTimeCodes::class)->generate($identifier);

    expect($code)->toBeInstanceOf(OneTimeCode::class)
        ->and($code)->toBeInstanceOf(Otp::class)
        ->and(DB::table('authkit_one_time_codes')->where('identifier', $identifier)->value('token'))
        ->toBe(legacyHash($identifier, $code->token));
});

it('keeps authkit codes in authkit table and otp codes in the otp table', function (): void {
    $identifier = 'split-' . bin2hex(random_bytes(4));

    app(OneTimeCodes::class)->generate($identifier);
    app(Simtabi\Laranail\Otp\Contracts\Otp::class)->generate('other-' . $identifier);

    expect(DB::table('authkit_one_time_codes')->count())->toBe(1)
        ->and(DB::table('otps')->count())->toBe(1);
});

it('hands a code to the otp store and back', function (): void {
    $identifier = 'cross-' . bin2hex(random_bytes(4));
    $code = app(OneTimeCodes::class)->generate($identifier);

    $store = new CodeStore(
        settings: static fn (): Settings => new Settings(length: 6, validity: 10, characters: '0123456789', maxAttempts: 5, key: (string) config('app.key')),
        model: OneTimeCode::class,
    );

    expect($store->validate($identifier, $code->token))->toBeTrue()
        ->and(app(OneTimeCodes::class)->validate($identifier, $code->token))->toBeFalse();
});

it('reads authkit settings on every call and reports an invalid one under authkit key', function (): void {
    config(['laranail.authkit.one_time_codes.length' => 8]);
    $code = app(OneTimeCodes::class)->generate('len-' . bin2hex(random_bytes(4)));

    expect(strlen($code->token))->toBe(8);

    config(['laranail.authkit.one_time_codes.max_attempts' => 0]);

    expect(fn () => app(OneTimeCodes::class)->validate('x', '12345678'))
        ->toThrow(InvalidArgumentException::class, 'laranail.authkit.one_time_codes.max_attempts');
});

it('does no storage of its own', function (): void {
    $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Services/OneTimeCodes.php');

    expect(substr_count($source, 'hash_hmac'))->toBe(0)
        ->and(substr_count($source, 'random_int'))->toBe(0)
        ->and(substr_count($source, '::query()'))->toBe(0)
        ->and(substr_count($source, '$this->store->'))->toBeGreaterThanOrEqual(3);
});
