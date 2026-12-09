<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rules\Password;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\PasswordPolicy;
use Simtabi\Laranail\AuthKit\Http\Requests\RegisterRequest;

/**
 * The NIST SP 800-63B-4 profile every password-setting path validates against.
 *
 * Candidates are passed as arguments rather than assigned to credential-named keys, and the
 * random ones come from random_bytes(), so nothing here is a credential literal.
 */

/** A random lower-case word: no digit, no symbol, no capital -- so no composition rule could pass it. */
function policyWord(int $length): string
{
    $word = '';

    while (strlen($word) < $length) {
        $word .= chr(ord('a') + random_int(0, 25));
    }

    return $word;
}

/** @return list<string> the messages the policy reports for this candidate */
function policyErrors(string $candidate, array $data = []): array
{
    return Validator::make(
        [...$data, 'password' => $candidate],
        ['password' => ['required', 'string', ...AuthKit::passwordRules()]],
    )->errors()->get('password');
}

it('needs 15 characters while a password can be the only factor', function (): void {
    expect(policyErrors(policyWord(14)))->not->toBe([])
        ->and(policyErrors(policyWord(15)))->toBe([]);
});

it('imposes no composition rule', function (): void {
    // Fifteen lower-case letters: a "must contain a digit" rule would refuse this.
    expect(policyErrors(policyWord(15)))->toBe([]);
});

it('accepts 64 characters and refuses 65', function (): void {
    expect(policyErrors(policyWord(64)))->toBe([])
        ->and(policyErrors(policyWord(65)))->not->toBe([]);
});

it('drops to 8 characters once every account must hold a second factor', function (): void {
    config()->set('laranail.authkit.two_factor.required', true);

    expect(policyErrors(policyWord(8)))->toBe([])
        ->and(policyErrors(policyWord(7)))->not->toBe([])
        ->and(AuthKit::twoFactorEnabled())->toBeTrue();
});

it('refuses a password from the bundled common list', function (): void {
    config()->set('laranail.authkit.two_factor.required', true);

    // Both sit in resources/passwords/common.txt; case does not rescue them.
    expect(policyErrors('baseball'))->toBe([__('laranail/authkit::messages.password_common')])
        ->and(policyErrors('SuperMan'))->toBe([__('laranail/authkit::messages.password_common')]);
});

it('refuses a short unit or a common word repeated', function (string $candidate): void {
    expect(policyErrors($candidate))->toContain(__('laranail/authkit::messages.password_common'));
})->with([
    'one character'   => [str_repeat('z', 16)],
    'four characters' => [str_repeat('qwer', 4)],
    'a common word'   => [str_repeat('football', 2)],
]);

it('still accepts a longer unit repeated, which is not a pattern on the list', function (): void {
    $unit = policyWord(8);

    expect(policyErrors($unit . $unit))->toBe([]);
});

it('refuses the account’s own name, address and the service’s name', function (): void {
    config()->set('app.name', 'Kumasi Ledger');
    $contextual = [__('laranail/authkit::messages.password_contextual')];

    expect(policyErrors(policyWord(10) . 'mensah', ['email' => 'ama.mensah@example.com']))->toBe($contextual)
        ->and(policyErrors('kwabena' . policyWord(10), ['name' => 'Kwabena Owusu']))->toBe($contextual)
        ->and(policyErrors(policyWord(9) . 'kumasi'))->toBe($contextual)
        // The domain is everyone's, so it is not the account's own.
        ->and(policyErrors(policyWord(9) . 'example', ['email' => 'ama.mensah@example.com']))->toBe([]);
});

it('refuses a password Have I Been Pwned has seen', function (): void {
    $candidate = policyWord(20);
    $hash = strtoupper(sha1($candidate));
    $this->pwnedRangeBody = substr($hash, 5) . ":42\r\n" . str_repeat('0', 35) . ':0';

    expect(policyErrors($candidate))->not->toBe([]);

    Http::assertSent(fn ($request): bool => $request->url() === 'https://api.pwnedpasswords.com/range/' . substr($hash, 0, 5)
        && $request->hasHeader('Add-Padding'));
});

it('lets a password through when Have I Been Pwned is down, and still applies the list', function (): void {
    $this->pwnedRangeStatus = 503;
    config()->set('laranail.authkit.two_factor.required', true);

    expect(policyErrors(policyWord(15)))->toBe([])
        ->and(policyErrors('baseball'))->toBe([__('laranail/authkit::messages.password_common')]);
});

it('sends nothing when the breach check is off', function (): void {
    config()->set('laranail.authkit.passwords.check_breached', false);

    expect(policyErrors(policyWord(15)))->toBe([]);

    Http::assertNothingSent();
});

it('refuses what bcrypt would silently cut short, and allows it under argon2id', function (): void {
    // 25 characters of three bytes each: inside 64 characters, past bcrypt's 72 bytes.
    $candidate = str_repeat('語', 24) . 'x';
    expect(strlen($candidate))->toBeGreaterThan(72);

    config()->set('hashing.driver', 'bcrypt');
    expect(policyErrors($candidate))->toBe([__('laranail/authkit::messages.password_too_long_for_hasher', ['bytes' => 72])]);

    config()->set('hashing.driver', 'argon2id');
    expect(policyErrors($candidate))->toBe([]);
});

it('defers to the application’s own Password::defaults() when asked to', function (): void {
    config()->set('laranail.authkit.passwords.policy', 'application');
    Password::defaults(fn () => Password::min(10));

    expect(policyErrors(policyWord(10)))->toBe([])
        ->and(policyErrors(policyWord(9)))->not->toBe([])
        // The NIST list is not applied: the application owns the policy now.
        ->and(policyErrors('baseball12'))->toBe([]);
})->after(fn () => Password::defaults(null));

it('refuses an unknown policy rather than falling back to a weaker one', function (): void {
    config()->set('laranail.authkit.passwords.policy', 'lenient');

    AuthKit::passwordRules();
})->throws(InvalidArgumentException::class, "must be 'nist' or 'application'");

it('refuses a configured length below NIST’s floor', function (int $min, int $max, string $message): void {
    expect(fn () => new PasswordPolicy(minLength: $min, maxLength: $max, checkBreached: true))
        ->toThrow(InvalidArgumentException::class, $message);
})->with([
    'minimum below 8'       => [7, 64, 'at least 8'],
    'maximum below 64'      => [15, 63, 'at least 64'],
    'maximum below minimum' => [80, 70, 'at least 64'],
]);

it('is the rule set registration, reset and update all validate against', function (): void {
    $registration = RegisterRequest::rulesFor()['password'];

    expect($registration[0])->toBe('required')
        ->and(end($registration))->toBe('confirmed')
        ->and(array_slice($registration, 2, -1))->toHaveCount(count(AuthKit::passwordRules()));
});
