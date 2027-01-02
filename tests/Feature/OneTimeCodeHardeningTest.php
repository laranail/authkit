<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Simtabi\Laranail\AuthKit\Models\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;
use Illuminate\Contracts\Encryption\DecryptException;

/**
 * Behaviour the 2026-12-07 laranail/otp audit added, ported with its findings cited: F-002 to
 * F-006 and F-013. Settings validation is in OneTimeCodeConfigurationTest, as the account-lockout
 * pair already splits them.
 */
function wrongCodeFor(string $code): string
{
    return $code === '000000' ? '111111' : '000000';
}

it('deletes a code after the configured number of wrong guesses (F-002)', function (): void {
    config(['laranail.authkit.one_time_codes.max_attempts' => 3]);
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate('kofi@example.com');
    $wrong = wrongCodeFor($code->token);

    foreach (range(1, 3) as $ignored) {
        expect($codes->validate('kofi@example.com', $wrong))->toBeFalse();
    }

    expect($codes->validate('kofi@example.com', $code->token))->toBeFalse()
        ->and(OneTimeCode::query()->where('identifier', 'kofi@example.com')->count())->toBe(0);
});

it('still accepts the right code before the limit is reached (F-002)', function (): void {
    config(['laranail.authkit.one_time_codes.max_attempts' => 3]);
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate('kofi@example.com');

    (void) $codes->validate('kofi@example.com', wrongCodeFor($code->token));
    (void) $codes->validate('kofi@example.com', wrongCodeFor($code->token));

    expect($codes->validate('kofi@example.com', $code->token))->toBeTrue();
});

it('counts wrong guesses per identifier, not across identifiers (F-002)', function (): void {
    config(['laranail.authkit.one_time_codes.max_attempts' => 2]);
    $codes = app(OneTimeCodes::class);
    $mine = $codes->generate('ama@example.com');
    $codes->generate('kofi@example.com');

    (void) $codes->validate('kofi@example.com', '999999');
    (void) $codes->validate('kofi@example.com', '999999');

    expect($codes->validate('ama@example.com', $mine->token))->toBeTrue();
});

it('cancels earlier codes when a new one is issued (F-003)', function (): void {
    $codes = app(OneTimeCodes::class);
    $codes->generate('ama@example.com');
    $second = $codes->generate('ama@example.com');

    expect(OneTimeCode::query()->where('identifier', 'ama@example.com')->count())->toBe(1)
        ->and($codes->validate('ama@example.com', $second->token))->toBeTrue();
});

it('consumes a code with one conditional delete, so two validations cannot both succeed (F-004, F-006)', function (): void {
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate('ama@example.com');

    DB::enableQueryLog();
    DB::flushQueryLog();
    $first = $codes->validate('ama@example.com', $code->token);
    $queries = collect(DB::getQueryLog())->pluck('query');
    DB::disableQueryLog();

    expect($first)->toBeTrue()
        ->and($codes->validate('ama@example.com', $code->token))->toBeFalse()
        ->and($queries->filter(fn (string $sql): bool => str_starts_with(strtolower($sql), 'delete'))->count())->toBe(1)
        ->and($queries->contains(fn (string $sql): bool => str_contains(strtolower($sql), 'exists')))->toBeFalse()
        ->and($queries->contains(fn (string $sql): bool => str_starts_with(strtolower($sql), 'select')))->toBeFalse();
});

it('reserves an attempt before comparing the code, so parallel guesses cannot exceed the limit (F-002)', function (): void {
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate('ama@example.com');

    DB::enableQueryLog();
    DB::flushQueryLog();
    (void) $codes->validate('ama@example.com', wrongCodeFor($code->token));
    $queries = collect(DB::getQueryLog())->pluck('query')->map(fn (string $sql): string => strtolower($sql));
    DB::disableQueryLog();

    // Derived from the grammar, not written out: otp asserted `"attempts" < ?`, which is sqlite
    // and PostgreSQL quoting, and this suite also runs on MySQL and MariaDB, which use backticks.
    $column = strtolower(DB::connection()->getQueryGrammar()->wrap('attempts'));

    // Each request must win a bounded increment before it may compare a code. Comparing first
    // lets any number of concurrent guesses run while the counter still reads zero.
    expect($queries->first())->toStartWith('update')
        ->and($queries->first())->toContain($column . ' < ?');
});

it('refuses to compare a code once the attempt budget is reserved, even the right one (F-002)', function (): void {
    config(['laranail.authkit.one_time_codes.max_attempts' => 3]);
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate('ama@example.com');

    // As if three concurrent guesses had each reserved an attempt and not yet finished.
    OneTimeCode::query()->where('identifier', 'ama@example.com')->update(['attempts' => 3]);

    expect($codes->validate('ama@example.com', $code->token))->toBeFalse()
        ->and(OneTimeCode::query()->where('identifier', 'ama@example.com')->count())->toBe(0);
});

it('does not count a guess against an expired code (F-002)', function (): void {
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate('ama@example.com');
    OneTimeCode::query()->where('identifier', 'ama@example.com')->update(['expires_at' => now()->subMinute()]);

    (void) $codes->validate('ama@example.com', wrongCodeFor($code->token));

    expect(OneTimeCode::query()->where('identifier', 'ama@example.com')->value('attempts'))->toBe(0);
});

it('issues valid codes of the right length from a multibyte character set (F-005)', function (): void {
    config(['laranail.authkit.one_time_codes.characters' => 'ÄÖÜ']);

    $token = app(OneTimeCodes::class)->generate('ama@example.com')->token;

    expect(mb_check_encoding($token, 'UTF-8'))->toBeTrue()
        ->and(mb_strlen($token))->toBe(6)
        ->and(preg_match('/^[ÄÖÜ]{6}$/u', $token))->toBe(1);
});

it('validates a code drawn from a multibyte character set (F-005)', function (): void {
    config(['laranail.authkit.one_time_codes.characters' => 'ÄÖÜ']);
    $codes = app(OneTimeCodes::class);

    $code = $codes->generate('ama@example.com');

    expect($codes->validate('ama@example.com', $code->token))->toBeTrue();
});

it('stores a keyed hash of the code, not the code or a reversible form of it (F-013)', function (): void {
    $code = app(OneTimeCodes::class)->generate('ama@example.com');

    $stored = DB::table(config('laranail.authkit.one_time_codes.table'))
        ->where('identifier', 'ama@example.com')
        ->value('token');

    expect($stored)->not->toBe($code->token)
        ->and($stored)->toMatch('/^[0-9a-f]{64}$/')
        ->and(fn () => decrypt($stored))->toThrow(DecryptException::class);
});

it('binds the code to its identifier, so it fails for any other identifier (F-013)', function (): void {
    $codes = app(OneTimeCodes::class);
    $code = $codes->generate('ama@example.com');
    $codes->generate('kofi@example.com');

    expect($codes->validate('kofi@example.com', $code->token))->toBeFalse();
});

it('returns the plain code on the issued model without marking it dirty (F-013)', function (): void {
    $code = app(OneTimeCodes::class)->generate('ama@example.com');

    expect($code->token)->toMatch('/^\d{6}$/')
        ->and($code->isDirty('token'))->toBeFalse()
        ->and($code->fresh()->token)->not->toBe($code->token);
});
