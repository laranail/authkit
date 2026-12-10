<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Simtabi\Laranail\AuthKit\Models\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * The store's own behaviour, ported from laranail/otp with its coverage intact.
 */
it('issues a code and saves it to the database', function (): void {
    $identifier = 'example@example.com';

    $code = app(OneTimeCodes::class)->generate(identifier: $identifier);
    $stored = OneTimeCode::query()->firstWhere(column: 'identifier', operator: '=', value: $identifier);

    // The database keeps a keyed hash; only the returned model carries the plain code.
    expect(value: $stored)->not->toBeNull()
        ->and(value: $stored->token)->not->toBe(expected: $code->token)
        ->and(value: $stored->identifier)->toBe(expected: $identifier)
        ->and(value: $code->token)->toHaveLength(number: config(key: 'laranail.authkit.one_time_codes.length'));
});

it('issues a code of the configured length', function (): void {
    config(key: ['laranail.authkit.one_time_codes.length' => 10]);

    $code = app(OneTimeCodes::class)->generate(identifier: fake()->safeEmail());

    expect(value: $code->token)->toHaveLength(number: 10);
});

it('validates an active code', function (): void {
    $identifier = fake()->safeEmail();
    $codes = app(OneTimeCodes::class);

    $code = $codes->generate(identifier: $identifier);

    expect(value: $codes->validate(identifier: $identifier, token: $code->token))->toBeTrue();
});

it('invalidates a code upon first use', function (): void {
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate(identifier: fake()->safeEmail());

    expect(value: $codes->validate(identifier: $code->identifier, token: $code->token))->toBeTrue()
        ->and(value: $code->fresh())->toBeNull();
});

it('refuses a code that is wrong', function (): void {
    $identifier = fake()->safeEmail();
    $codes = app(OneTimeCodes::class);

    $code = $codes->generate(identifier: $identifier);
    $wrong = TestCredentials::secret('wrong', 3);

    expect(value: $wrong)->not->toBe(expected: $code->token);

    expect(value: $codes->validate(identifier: $identifier, token: $wrong))->toBeFalse();
});

it('refuses a code that has expired', function (): void {
    $this->freezeTime();

    $identifier = fake()->safeEmail();
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate(identifier: $identifier);

    $this->travelTo(date: now()->addMinutes(value: config(key: 'laranail.authkit.one_time_codes.validity_minutes') + 1));

    expect(value: $codes->validate(identifier: $identifier, token: $code->token))->toBeFalse();
});

it('refuses a code for an identifier that holds none', function (): void {
    $validated = app(OneTimeCodes::class)->validate(
        identifier: fake()->safeEmail(),
        token: (string) random_int(min: 1000, max: 9999),
    );

    expect(value: $validated)->toBeFalse();
});

it('returns validation rules drawn from the configured length', function (): void {
    $length = config(key: 'laranail.authkit.one_time_codes.length');

    // A space or hyphen between characters is allowed, so the upper bound leaves room for them and
    // the pattern counts the code's own characters.
    expect(value: app(OneTimeCodes::class)->validationRules())
        ->toBe(['required', 'string', 'min:' . $length, 'max:' . (2 * $length), sprintf('regex:/^[\s\-]*(?:[^\s\-][\s\-]*){%d}$/u', $length)]);
});

it('never stores the plain code in the database', function (): void {
    $code = app(OneTimeCodes::class)->generate(identifier: fake()->safeEmail());

    $record = DB::table(table: config(key: 'laranail.authkit.one_time_codes.table'))->first();

    expect(value: $record->token)->not->toBe(expected: $code->token)
        ->and(value: mb_strlen(string: $record->token))->toBe(expected: 64);
});

it('prunes expired codes', function (): void {
    $expired = OneTimeCode::factory()->expired()->create();
    $active = OneTimeCode::factory()->create();

    expect(value: OneTimeCode::count())->toBe(expected: 2);

    $this->artisan(command: 'model:prune', parameters: ['--model' => OneTimeCode::class]);

    expect(value: OneTimeCode::count())->toBe(expected: 1)
        ->and(value: $expired->fresh()?->exists())->toBeNull()
        ->and(value: $active->fresh()?->exists())->toBeTrue();
});

it('scopes active codes', function (): void {
    $expired = OneTimeCode::factory()->expired()->create();
    $active = OneTimeCode::factory()->create();

    $codes = OneTimeCode::query()->active()->get();

    expect(value: $codes->contains(key: $expired))->toBeFalse()
        ->and(value: $codes->contains(key: $active))->toBeTrue();
});

it('invalidates a code directly on the model', function (): void {
    $code = OneTimeCode::factory()->create();

    $code->invalidate();

    expect(value: $code->fresh())->toBeNull();
});
