<?php

declare(strict_types=1);

use PragmaRX\Google2FA\Google2FA;
use Illuminate\Support\Facades\Cache;
use Simtabi\Laranail\Otp\Algorithms\Totp;
use Simtabi\Laranail\Otp\Algorithms\Secret;
use Simtabi\Laranail\Otp\Replay\CacheReplayGuard;
use Simtabi\Laranail\Otp\Verification\TotpVerifier;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;

/**
 * A3 starts here: the path authkit uses today (Fortify's provider over pragmarx/google2fa) and the
 * path laranail/otp offers (its Totp and replay guard), run over the same secrets, codes and times.
 * Where they agree, delegating is safe. Where they differ, the difference is pinned and named.
 */
function fortify(): TwoFactorAuthenticationProvider
{
    return app(TwoFactorAuthenticationProvider::class);
}

function otpVerifier(): TotpVerifier
{
    return new TotpVerifier(new Totp, new CacheReplayGuard(Cache::store('array')));
}

function stepCode(string $base32, int $stepOffset): string
{
    return (new Google2FA)->oathTotp($base32, intdiv(time(), 30) + $stepOffset);
}

beforeEach(function (): void {
    // pragmarx/google2fa reads time() itself, which a frozen Carbon does not move, so these run on the
    // real clock; the wait keeps a step boundary from falling between generating a code and checking it.
    if (30 - (time() % 30) <= 2) {
        sleep(3);
    }

    Cache::flush();
    $this->secret = fortify()->generateSecretKey(32);
});

it('reads the secrets Fortify generates, and derives the same code', function (): void {
    expect(strlen($this->secret))->toBe(32)
        ->and((new Totp)->at(Secret::fromBase32($this->secret)->bytes(), time()))
        ->toBe(stepCode($this->secret, 0));
});

it('accepts the same steps inside the window and refuses the same outside it', function (): void {
    foreach ([-3, -2, -1, 0, 1, 2, 3] as $offset) {
        $code = stepCode($this->secret, $offset);
        $bytes = Secret::fromBase32($this->secret)->bytes();

        Cache::flush();
        $theirs = fortify()->verify($this->secret, $code);

        $ours = (new Totp)->verify($bytes, $code) !== null;

        expect($ours)->toBe($theirs, "offset {$offset}");
    }
});

it('refuses a code replayed after use, in both', function (): void {
    $code = stepCode($this->secret, 0);
    $bytes = Secret::fromBase32($this->secret)->bytes();

    expect(fortify()->verify($this->secret, $code))->toBeTrue()
        ->and(fortify()->verify($this->secret, $code))->toBeFalse()
        ->and(otpVerifier()->verify('s', $bytes, $code))->toBeTrue()
        ->and(otpVerifier()->verify('s', $bytes, $code))->toBeFalse();
});

it('differs on an earlier step used after a later one, and the difference is pinned', function (): void {
    $bytes = Secret::fromBase32($this->secret)->bytes();
    $later = stepCode($this->secret, 1);
    $earlier = stepCode($this->secret, -1);

    // Fortify keeps the newest step used and refuses anything not newer than it.
    expect(fortify()->verify($this->secret, $later))->toBeTrue()
        ->and(fortify()->verify($this->secret, $earlier))->toBeFalse();

    // otp's guard claims each step once, so an earlier unused step is still accepted.
    expect(otpVerifier()->verify('s', $bytes, $later))->toBeTrue()
        ->and(otpVerifier()->verify('s', $bytes, $earlier))->toBeTrue();
});
