<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;

class BindingOtherTableUser extends User
{
    protected $table = 'deletion_test_users';
}

/** G3. Positive case first: a code must work for the purpose it was minted for. */
it('accepts a code for the purpose it was issued for', function (): void {
    $user = User::factory()->create();
    $identity = app(OneTimeCodeIdentity::class)->for($user, OneTimeCodePurpose::TwoFactorChallenge, TwoFactorMethod::EMAIL);
    $codes = app(OneTimeCodes::class);

    $code = $codes->generate($identity);

    expect($codes->validate($identity, $code->token))->toBeTrue();
});

it('refuses a code minted for a different purpose, for every ordered pair', function (): void {
    $user = User::factory()->create();
    $identity = app(OneTimeCodeIdentity::class);
    $codes = app(OneTimeCodes::class);
    $pairs = 0;

    foreach (OneTimeCodePurpose::cases() as $minted) {
        foreach (OneTimeCodePurpose::cases() as $presented) {
            if ($minted === $presented) {
                continue;
            }

            $pairs++;
            $code = $codes->generate($identity->for($user, $minted, TwoFactorMethod::EMAIL));

            expect($codes->validate($identity->for($user, $presented, TwoFactorMethod::EMAIL), $code->token))->toBeFalse();
        }
    }

    // Six purposes, so thirty ordered pairs. A case added to the enum without a thought about
    // isolation must make this count wrong rather than go unexercised.
    expect($pairs)->toBe(30);
});

it('refuses a code minted for a different method', function (): void {
    $user = User::factory()->create();
    $identity = app(OneTimeCodeIdentity::class);
    $codes = app(OneTimeCodes::class);

    $code = $codes->generate($identity->for($user, OneTimeCodePurpose::TwoFactorChallenge, TwoFactorMethod::EMAIL));

    expect($codes->validate($identity->for($user, OneTimeCodePurpose::TwoFactorChallenge, TwoFactorMethod::SMS), $code->token))->toBeFalse();
});

/** G4. The account key distinguishes the same id in two tables, and this is what depends on it. */
it('refuses a code minted for another account, including the same id in another table', function (): void {
    $identity = app(OneTimeCodeIdentity::class);
    $codes = app(OneTimeCodes::class);

    $mine = User::factory()->create();
    $theirs = User::factory()->create();

    $sameId = new BindingOtherTableUser;
    $sameId->forceFill(['id' => $mine->getKey()]);

    $code = $codes->generate($identity->for($mine, OneTimeCodePurpose::Passwordless, TwoFactorMethod::EMAIL));

    expect($sameId->getKey())->toBe($mine->getKey())
        ->and($codes->validate($identity->for($theirs, OneTimeCodePurpose::Passwordless, TwoFactorMethod::EMAIL), $code->token))->toBeFalse()
        ->and($codes->validate($identity->for($sameId, OneTimeCodePurpose::Passwordless, TwoFactorMethod::EMAIL), $code->token))->toBeFalse()
        ->and($codes->validate($identity->for($mine, OneTimeCodePurpose::Passwordless, TwoFactorMethod::EMAIL), $code->token))->toBeTrue();
});

it('stores no address or phone number', function (): void {
    $user = User::factory()->create(['email' => 'ama@example.com']);
    $identity = app(OneTimeCodeIdentity::class)->for($user, OneTimeCodePurpose::Passwordless, TwoFactorMethod::EMAIL);

    app(OneTimeCodes::class)->generate($identity);

    $stored = DB::table(config('laranail.authkit.one_time_codes.table'))->first();

    // The destination is not an input to the identifier, so the table cannot hold contact data
    // even by accident -- the same digest-only discipline the suspicious-login feature states.
    expect((array) $stored)->not->toContain('ama@example.com')
        ->and($stored->identifier)->toMatch('/^[0-9a-f]{64}$/')
        ->and(json_encode($stored))->not->toContain('example.com');
});

/** G10. Rotating the key invalidates every outstanding code, the way it does a TOTP secret. */
it('refuses every outstanding code after the application key is rotated', function (): void {
    $user = User::factory()->create();
    $identity = app(OneTimeCodeIdentity::class);
    $codes = app(OneTimeCodes::class);

    $before = $identity->for($user, OneTimeCodePurpose::TwoFactorChallenge, TwoFactorMethod::EMAIL);
    $code = $codes->generate($before);

    config(['app.key' => 'base64:' . base64_encode(random_bytes(32))]);

    $after = $identity->for($user, OneTimeCodePurpose::TwoFactorChallenge, TwoFactorMethod::EMAIL);

    // Both halves move: the identifier the code would be looked up under, and the hash it is
    // compared against. Nothing escapes -- a rotated key reads as "no code", not as an error.
    expect($after)->not->toBe($before)
        ->and($codes->validate($after, $code->token))->toBeFalse()
        ->and($codes->validate($before, $code->token))->toBeFalse();
});

it('refuses to mint an identifier with no application key', function (): void {
    config(['app.key' => '']);

    app(OneTimeCodeIdentity::class)->for(User::factory()->create(), OneTimeCodePurpose::Passwordless, TwoFactorMethod::EMAIL);
})->throws(RuntimeException::class, 'The application key [app.key] is not set');
