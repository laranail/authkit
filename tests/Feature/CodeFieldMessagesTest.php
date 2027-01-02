<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Validator;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

/**
 * The rules a code field is validated with, and the messages they produce. A5 of the otp refactor
 * considered replacing them with otp's `OtpFormat` and kept them: that rule fails with one
 * different sentence, and `proofRulesFor()` reads the `min:` and `max:` strings out of this list,
 * which a rule object would hide.
 */
function messageFor(array $rules, string $value): ?string
{
    $validator = Validator::make(['code' => $value], ['code' => $rules]);

    return $validator->fails() ? $validator->errors()->first('code') : null;
}

it('keeps the authenticator code rules and their messages', function (): void {
    $rules = app(TwoFactorAuthentication::class)->codeRulesFor(User::factory()->create());

    expect($rules)->toBe(['required', 'string', 'min:6', 'max:12', 'regex:/^[\s\-]*(?:\d[\s\-]*){6}$/'])
        ->and(messageFor($rules, '12345'))->toBe('The code field must be at least 6 characters.')
        ->and(messageFor($rules, 'abcdef'))->toBe('The code field format is invalid.')
        ->and(messageFor($rules, ''))->toBe('The code field is required.')
        ->and(messageFor($rules, '123 456'))->toBeNull();
});

it('keeps the proof bound a list of plain strings', function (): void {
    $rules = app(TwoFactorAuthentication::class)->proofRulesFor(User::factory()->create());

    expect($rules)->each->toBeString()
        ->and($rules)->toBe(['required', 'string', 'min:6', 'max:21'])
        ->and(messageFor($rules, '12345'))->toBe('The code field must be at least 6 characters.');
});

it('keeps the delivered code rules on the configured length', function (): void {
    config(['laranail.authkit.one_time_codes.length' => 8]);

    $rules = app(OneTimeCodes::class)->validationRules();

    expect($rules)->each->toBeString()
        ->and(messageFor($rules, '1234567'))->toBe('The code field must be at least 8 characters.');
});
