<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use PragmaRX\Google2FA\Google2FA;
use Illuminate\Support\Facades\Validator;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

// A code read off a phone is typed as "123 456" or "123-456". The separators are not part of it, so
// a spaced right code is right, a spaced wrong code is wrong, and the length still counts.

function spaced(string $code, string $separator = ' '): string
{
    return implode($separator, str_split($code, 3));
}

it('accepts a right code typed with a space or a hyphen between its halves', function (): void {
    $codes = app(OneTimeCodes::class);

    $first = $codes->generate('ama@example.com')->token;
    expect($codes->validate('ama@example.com', spaced($first)))->toBeTrue();

    $second = $codes->generate('ama@example.com')->token;
    expect($codes->validate('ama@example.com', ' ' . spaced($second, '-') . ' '))->toBeTrue();
});

it('still refuses a wrong code, however it is spaced, and counts the attempt', function (): void {
    $codes = app(OneTimeCodes::class);
    $right = $codes->generate('kofi@example.com')->token;
    $wrong = $right === '000000' ? '111111' : '000000';

    expect($codes->validate('kofi@example.com', spaced($wrong)))->toBeFalse()
        ->and($codes->validate('kofi@example.com', $right))->toBeTrue();
});

it('validates the length of the code, not of what was typed', function (): void {
    $rules = ['code' => app(OneTimeCodes::class)->validationRules()];

    expect(Validator::make(['code' => '123 456'], $rules)->passes())->toBeTrue()
        ->and(Validator::make(['code' => '123-456'], $rules)->passes())->toBeTrue()
        ->and(Validator::make(['code' => '12 345'], $rules)->fails())->toBeTrue()
        ->and(Validator::make(['code' => '1234 567'], $rules)->fails())->toBeTrue()
        ->and(Validator::make(['code' => '- - - - - -'], $rules)->fails())->toBeTrue();
});

it('keeps a separator the alphabet uses as part of the code', function (): void {
    config(['laranail.authkit.one_time_codes.characters' => 'AB-']);

    $rules = app(OneTimeCodes::class)->validationRules();

    // Only whitespace is a separator now; the hyphen counts toward the length.
    expect(end($rules))->toBe('regex:/^[\s]*(?:[^\s][\s]*){6}$/u')
        ->and(Validator::make(['code' => 'AB-A-B'], ['code' => $rules])->passes())->toBeTrue()
        ->and(Validator::make(['code' => 'AB A-B'], ['code' => $rules])->fails())->toBeTrue();
});

it('accepts an authenticator code typed as the app shows it', function (): void {
    $user = User::factory()->create();
    $twoFactor = app(TwoFactorAuthentication::class);
    $secret = $twoFactor->begin($user)['secret'];
    (void) $twoFactor->confirm($user, spaced((new Google2FA)->getCurrentOtp($secret)));
    cache()->flush();

    expect($twoFactor->enabled($user->fresh()))->toBeTrue()
        ->and(Validator::make(['code' => '123 456'], ['code' => $twoFactor->codeRulesFor($user->fresh())])->passes())->toBeTrue()
        ->and($twoFactor->verifyChallenge($user->fresh(), spaced((new Google2FA)->getCurrentOtp($secret), '-')))->toBeTrue();
});
