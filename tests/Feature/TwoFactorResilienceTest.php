<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use Laravel\Fortify\RecoveryCode;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Simtabi\Laranail\AuthKit\Tests\Support\LocklessStore;
use Simtabi\Laranail\AuthKit\Services\TwoFactorChallenges;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;
use Simtabi\Laranail\AuthKit\Exceptions\SingleUseLockException;

trait TwoFactorEnabledEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.two_factor.enabled', true);
    }
}

uses(TwoFactorEnabledEnvironment::class);

beforeEach(function (): void {
    $this->user = User::factory()->create();
});

/**
 * A cache store that is not a `LockProvider`, covering Laravel's `apc`, `session` and `storage`
 * stores. `Cache::lock()` on one of them fails with PHP's `Error: Call to undefined method`, which
 * surfaces as a 500 rather than a cache exception.
 */
function withoutLockSupport(string $name = 'locklessprobe'): void
{
    LocklessStore::activate($name);

    expect(Cache::getStore())->not->toBeInstanceOf(LockProvider::class);
}

// `decrypt()` tried `Crypt::decryptString()` and fell back to the global `decrypt()`; when both
// failed — a rotated or mismatched APP_KEY — the exception escaped, so the user got a 500 from the
// challenge rather than a clean failure. `recoveryCodes()` in the same class already caught
// `Throwable` and returned `[]`, so the file disagreed with itself.
it('fails a challenge cleanly when the stored secret cannot be decrypted', function (): void {
    $this->user->forceFill([
        'two_factor_method'       => 'totp',
        'two_factor_secret'       => TestCredentials::secret('unreadable'),
        'two_factor_confirmed_at' => now(),
    ])->save();

    $twoFactor = app(TwoFactorAuthentication::class);

    expect($twoFactor->verifyChallenge($this->user->fresh(), '123456'))->toBeFalse();
});

it('starts a fresh enrolment when the pending secret cannot be decrypted', function (): void {
    $this->user->forceFill([
        'two_factor_method'       => 'none',
        'two_factor_secret'       => TestCredentials::secret('unreadable'),
        'two_factor_confirmed_at' => null,
    ])->save();

    $setup = app(TwoFactorAuthentication::class)->beginTotp($this->user->fresh());

    expect($setup['secret'])->toBeString()->not->toBe('')
        ->and($setup['qr_code_url'])->toContain('otpauth://');
});

// A store without locks used to degrade silently, leaving concurrent requests free to spend one
// recovery code or challenge twice. The default now refuses before the read/verify/write sequence.
it('refuses to verify a two-factor challenge when the cache store cannot lock', function (): void {
    $recovery = RecoveryCode::generate();
    $this->user->forceFill([
        'two_factor_method'         => 'totp',
        'two_factor_secret'         => Crypt::encryptString('JBSWY3DPEHPK3PXP'),
        'two_factor_recovery_codes' => Crypt::encryptString(json_encode([$recovery], JSON_THROW_ON_ERROR)),
        'two_factor_confirmed_at'   => now(),
    ])->save();

    withoutLockSupport();

    $twoFactor = app(TwoFactorAuthentication::class);

    expect(fn () => $twoFactor->verifyChallenge($this->user->fresh(), $recovery))
        ->toThrow(SingleUseLockException::class)
        // Fail closed, not consume: the same recovery code is still there for a correctly
        // configured store or a retry after the operator fixes the cache.
        ->and($twoFactor->recoveryCodes($this->user->fresh()))->toBe([$recovery]);
});

it('refuses to confirm enrolment when the cache store cannot lock', function (): void {
    withoutLockSupport();

    $twoFactor = app(TwoFactorAuthentication::class);
    $setup = $twoFactor->beginTotp($this->user);

    expect(fn () => $twoFactor->confirm($this->user->fresh(), (new PragmaRX\Google2FA\Google2FA)->getCurrentOtp($setup['secret'])))
        ->toThrow(SingleUseLockException::class)
        ->and($twoFactor->enabled($this->user->fresh()))->toBeFalse();
});

it('refuses a lockless challenge endpoint with 503 and leaves the challenge unconsumed', function (): void {
    $recovery = RecoveryCode::generate();
    $this->user->forceFill([
        'two_factor_method'         => 'totp',
        'two_factor_secret'         => Crypt::encryptString('JBSWY3DPEHPK3PXP'),
        'two_factor_recovery_codes' => Crypt::encryptString(json_encode([$recovery], JSON_THROW_ON_ERROR)),
        'two_factor_confirmed_at'   => now(),
    ])->save();

    withoutLockSupport();

    $token = bin2hex(random_bytes(32));
    $key = TwoFactorChallenges::keyFor($token);
    cache()->put($key, ['user_id' => $this->user->id, 'guard' => 'web'], now()->addMinutes(5));

    $this->postJson(route('laranail-auth-api.two-factor.challenge'), [
        'challenge_token' => $token,
        'code'            => $recovery,
    ])->assertStatus(503)->assertJsonPath('status', 'error');

    expect(cache()->get($key))->toBeArray()
        ->and(app(TwoFactorAuthentication::class)->recoveryCodes($this->user->fresh()))->toBe([$recovery]);
});

it('verifies without a lock only when the operator explicitly opts out', function (): void {
    config()->set('laranail.authkit.single_use.require_lock', false);
    withoutLockSupport();

    $twoFactor = app(TwoFactorAuthentication::class);
    $setup = $twoFactor->beginTotp($this->user);
    (void) $twoFactor->confirm($this->user, (new PragmaRX\Google2FA\Google2FA)->getCurrentOtp($setup['secret']));

    // The positive case is the one that carries the behaviour this test is named for. Asserting
    // only that a wrong code fails passes just as well when the lock-less branch denies
    // everything: measured by making it `return false;`, all three tests in this file stayed
    // green. A correct code has to verify.
    cache()->flush();
    $otp = (new PragmaRX\Google2FA\Google2FA)->getCurrentOtp($setup['secret']);

    expect($twoFactor->verifyChallenge($this->user->fresh(), $otp))->toBeTrue()
        ->and($twoFactor->verifyChallenge($this->user->fresh(), '000000'))->toBeFalse();
});

// Deprecated, not removed: `laranail/authkit-preset` and applications call `begin()` and `verify()`,
// and a caller nobody found still works. Both forward, so the old path keeps its behaviour exactly.
it('keeps the deprecated begin() and verify() working', function (): void {
    $twoFactor = app(TwoFactorAuthentication::class);

    $setup = $twoFactor->begin($this->user);
    expect($setup['secret'])->toBeString()->not->toBe('')
        ->and($setup['qr_code_url'])->toContain('otpauth://');

    (void) $twoFactor->confirm($this->user, (new PragmaRX\Google2FA\Google2FA)->getCurrentOtp($setup['secret']));

    // Fortify's provider is replay-aware and `confirm()` just consumed this window's code, so the
    // same code is correctly refused a second time. The case above flushes for the same reason.
    cache()->flush();
    $otp = (new PragmaRX\Google2FA\Google2FA)->getCurrentOtp($setup['secret']);

    expect($twoFactor->verify($this->user->fresh(), $otp))->toBeTrue()
        ->and($twoFactor->verify($this->user->fresh(), '000000'))->toBeFalse();
});

/**
 * A store that *is* a `LockProvider` but whose lock always times out.
 *
 * `withoutLockSupport()` above covers the store that cannot lock at all. This covers the other
 * branch: the lock is taken and `block()` gives up. That branch was unreachable until the catch was
 * fixed, because it caught `Illuminate\Cache\LockTimeoutException`, a class that does not exist --
 * the real one is `Illuminate\Contracts\Cache\LockTimeoutException`. A catch on a missing class
 * never matches, so the timeout propagated and both endpoints answered 500 under contention
 * instead of degrading.
 */
function withLockThatTimesOut(): void
{
    $store = new class extends ArrayStore
    {
        public function lock($name, $seconds = 0, $owner = null): Lock
        {
            return new class implements Lock
            {
                public function get($callback = null): bool
                {
                    return false;
                }

                public function block($seconds, $callback = null): mixed
                {
                    throw new LockTimeoutException;
                }

                public function release(): bool
                {
                    return true;
                }

                public function owner(): string
                {
                    return 'probe';
                }

                public function forceRelease(): void {}
            };
        }
    };

    // Non-vacuity: it must really be a LockProvider, or the code takes the no-lock branch above and
    // this asserts the wrong thing entirely.
    expect($store)->toBeInstanceOf(LockProvider::class);

    Cache::extend('locktimeoutprobe', fn (): Repository => Cache::repository($store));
    config()->set('cache.stores.locktimeoutprobe', ['driver' => 'locktimeoutprobe']);
    config()->set('cache.default', 'locktimeoutprobe');
    Cache::forgetDriver('locktimeoutprobe');
    app()->forgetInstance('cache.store');

    expect(Cache::getStore())->toBeInstanceOf(LockProvider::class);
}

it('refuses a challenge rather than erroring when the user lock times out', function (): void {
    $this->user->forceFill([
        'two_factor_method'       => 'totp',
        'two_factor_secret'       => Crypt::encryptString('JBSWY3DPEHPK3PXP'),
        'two_factor_confirmed_at' => now(),
    ])->save();

    withLockThatTimesOut();

    // Returns false -- a refused code -- instead of letting LockTimeoutException escape as a 500.
    expect(app(TwoFactorAuthentication::class)->verifyChallenge($this->user->fresh(), '123456'))
        ->toBeFalse();
});
