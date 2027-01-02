<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Laravel\Fortify\RecoveryCode;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

/**
 * Recovery codes stay in the users column, as an encrypted JSON list, because Fortify's own
 * `TwoFactorAuthenticatable` reads and writes that column. A4 of the otp refactor measured the
 * alternative (laranail/otp keeps them in its own table) and chose not to move them.
 */
it('writes the list Fortify reads', function (): void {
    $user = User::factory()->create();
    $codes = app(TwoFactorAuthentication::class)->rotateRecoveryCodes($user);

    $stored = json_decode(app('encrypter')->decryptString((string) $user->fresh()->getRawOriginal('two_factor_recovery_codes')), true);

    expect($stored)->toBe($codes)
        ->and($codes)->toHaveCount(8)
        ->and($codes[0])->toMatch('/^[A-Za-z0-9]{10}-[A-Za-z0-9]{10}$/')
        ->and(RecoveryCode::generate())->toMatch('/^[A-Za-z0-9]{10}-[A-Za-z0-9]{10}$/');
});

it('reads a list a Fortify-written column holds', function (): void {
    $user = User::factory()->create();
    $codes = [RecoveryCode::generate(), RecoveryCode::generate()];

    // Fortify's own trait writes with encrypt(), which serialises the string first.
    $user->forceFill(['two_factor_recovery_codes' => encrypt(json_encode($codes))])->save();

    expect(app(TwoFactorAuthentication::class)->recoveryCodes($user->fresh()))->toBe($codes);
});

it('resumes a secret Fortify wrote with encrypt()', function (): void {
    $user = User::factory()->create(['email_verified_at' => now()]);
    $secret = app(TwoFactorAuthenticationProvider::class)->generateSecretKey(32);

    $user->forceFill([
        'two_factor_secret'       => encrypt($secret),
        'two_factor_confirmed_at' => null,
        'two_factor_method'       => 'none',
    ])->save();

    expect(app(TwoFactorAuthentication::class)->beginTotp($user->fresh())['secret'])->toBe($secret);
});
