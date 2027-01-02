<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Laravel\Fortify\RecoveryCode;
use Illuminate\Support\Facades\Validator;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;
use Laravel\Fortify\Actions\EnableTwoFactorAuthentication;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

function enrolledWith(TwoFactorMethod $method): User
{
    $user = User::factory()->create();

    $user->forceFill([
        'two_factor_method'       => $method->value,
        'two_factor_confirmed_at' => now(),
    ])->save();

    return $user->fresh();
}

it('honours a confirmed channel factor with no secret', function (): void {
    $twoFactor = app(TwoFactorAuthentication::class);

    expect($twoFactor->enabled(enrolledWith(TwoFactorMethod::EMAIL)))->toBeTrue()
        ->and($twoFactor->enabled(enrolledWith(TwoFactorMethod::SMS)))->toBeTrue();
});

/**
 * G1, at the service. A flag that can waive an enrolled factor turns the second factor off for
 * everyone, which is what `enabled()` did until the API login stopped consulting the feature switch.
 */
it('honours an enrolled factor whatever the configuration says', function (): void {
    config([
        'laranail.authkit.two_factor.enabled'       => false,
        'laranail.authkit.two_factor.methods.email' => false,
        'laranail.authkit.two_factor.methods.totp'  => false,
    ]);

    expect(app(TwoFactorAuthentication::class)->enabled(enrolledWith(TwoFactorMethod::EMAIL)))->toBeTrue();
});

it('reads an unconfirmed or unknown method as no factor at all', function (): void {
    $twoFactor = app(TwoFactorAuthentication::class);

    $unconfirmed = User::factory()->create();
    $unconfirmed->forceFill(['two_factor_method' => TwoFactorMethod::EMAIL->value])->save();

    $unknown = User::factory()->create();
    $unknown->forceFill(['two_factor_method' => 'carrier-pigeon', 'two_factor_confirmed_at' => now()])->save();

    // The column is a plain string now, so an unknown value is reachable by a direct write. It must
    // read as no factor rather than as a factor nothing can satisfy.
    expect($twoFactor->enabled($unconfirmed->fresh()))->toBeFalse()
        ->and($twoFactor->enabled($unknown->fresh()))->toBeFalse()
        ->and($twoFactor->enabled(User::factory()->create()))->toBeFalse();
});

/**
 * G11. Hardcoding `size:6` beside a configured length of 8 rejects every code the package issues,
 * and no test of the happy path would notice while the default length is 6.
 */
it('validates a channel code against the rules the store generates to', function (): void {
    config(['laranail.authkit.one_time_codes.length' => 8]);

    $user = enrolledWith(TwoFactorMethod::EMAIL);
    $rules = app(TwoFactorAuthentication::class)->codeRulesFor($user);

    expect($rules)->toBe(app(OneTimeCodes::class)->validationRules());

    $code = app(OneTimeCodes::class)->generate('ama@example.com')->token;

    expect(Validator::make(['code' => $code], ['code' => $rules])->passes())->toBeTrue()
        ->and(Validator::make(['code' => '123456'], ['code' => $rules])->passes())->toBeFalse();
});

it('keeps the six-digit shape for an authenticator code', function (): void {
    $rules = app(TwoFactorAuthentication::class)->codeRulesFor(enrolledWith(TwoFactorMethod::TOTP));

    expect(Validator::make(['code' => '123456'], ['code' => $rules])->passes())->toBeTrue()
        ->and(Validator::make(['code' => '12345'], ['code' => $rules])->passes())->toBeFalse()
        ->and(Validator::make(['code' => 'abcdef'], ['code' => $rules])->passes())->toBeFalse();
});

it('admits both a method code and a recovery code where a step-up accepts either', function (): void {
    $twoFactor = app(TwoFactorAuthentication::class);
    $recovery = RecoveryCode::generate();

    // Behaviour preserved: this is what `min:6|max:21` expressed, now derived from both lengths.
    $totp = $twoFactor->proofRulesFor(enrolledWith(TwoFactorMethod::TOTP));
    expect($totp)->toBe(['required', 'string', 'min:6', 'max:21'])
        ->and(Validator::make(['code' => '123456'], ['code' => $totp])->passes())->toBeTrue()
        ->and(Validator::make(['code' => $recovery], ['code' => $totp])->passes())->toBeTrue();

    // And widened, not refused, when a channel code is longer than a recovery code.
    config(['laranail.authkit.one_time_codes.length' => 24]);
    $channel = $twoFactor->proofRulesFor(enrolledWith(TwoFactorMethod::EMAIL));

    // The upper bound leaves room for a space or hyphen between each character.
    expect($channel)->toBe(['required', 'string', 'min:21', 'max:48'])
        ->and(Validator::make(['code' => $recovery], ['code' => $channel])->passes())->toBeTrue();
});

/**
 * Fortify's own enrolment writes a secret and a confirmation time and knows no method column, so an
 * application moving to this package holds such accounts as `none`. Reading that as "no factor"
 * signs every one of them in on the password alone.
 */
it('keeps the factor of an account enrolled by Fortify itself', function (): void {
    $user = User::factory()->create();
    app(EnableTwoFactorAuthentication::class)($user);
    $user->forceFill(['two_factor_confirmed_at' => now()])->save();
    $twoFactor = app(TwoFactorAuthentication::class);

    expect($twoFactor->enabled($user->fresh()))->toBeTrue()
        ->and($twoFactor->methodFor($user->fresh()))->toBe(TwoFactorMethod::TOTP);

    $user->forceFill(['two_factor_confirmed_at' => null])->save();

    expect($twoFactor->enabled($user->fresh()))->toBeFalse()
        ->and($twoFactor->methodFor($user->fresh()))->toBe(TwoFactorMethod::NONE);
});
