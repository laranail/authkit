<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use PragmaRX\Google2FA\Google2FA;
use Laravel\Fortify\TwoFactorAuthenticationProvider;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider as ProviderContract;

trait TotpReplayEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.two_factor.enabled', true);
    }
}

uses(TotpReplayEnvironment::class);

/**
 * Fortify's provider wraps its cache reads and writes in `rescue()`, so when that cache fails it
 * verifies without recording the step and the same code passes again for the rest of its window.
 * This is that failure: a provider whose own cache throws, under an otherwise healthy application.
 */
function providerWithBrokenCache(): void
{
    $broken = new class(new ArrayStore) extends Repository
    {
        public function get($key, $default = null): mixed
        {
            throw new RuntimeException('cache down');
        }

        public function put($key, $value, $ttl = null): bool
        {
            throw new RuntimeException('cache down');
        }
    };

    app()->singleton(ProviderContract::class, static fn (): TwoFactorAuthenticationProvider => new TwoFactorAuthenticationProvider(new Google2FA, $broken));
    app()->forgetInstance(TwoFactorAuthentication::class);
}

beforeEach(function (): void {
    // pragmarx/google2fa reads time() itself, so keep a step boundary out of the test.
    if (30 - (time() % 30) <= 2) {
        sleep(3);
    }
});

it('refuses a code a second time when the provider could not record it', function (): void {
    $user = User::factory()->create();
    $twoFactor = app(TwoFactorAuthentication::class);
    $setup = $twoFactor->beginTotp($user);
    (void) $twoFactor->confirm($user, (new Google2FA)->getCurrentOtp($setup['secret']));
    cache()->flush();

    providerWithBrokenCache();
    $twoFactor = app(TwoFactorAuthentication::class);
    $code = (new Google2FA)->getCurrentOtp($setup['secret']);

    expect($twoFactor->verifyChallenge($user->fresh(), $code))->toBeTrue()
        ->and($twoFactor->verifyChallenge($user->fresh(), $code))->toBeFalse();
});

it('still lets a different user hold the same code', function (): void {
    $twoFactor = app(TwoFactorAuthentication::class);
    $users = [User::factory()->create(), User::factory()->create()];
    $secrets = [];

    foreach ($users as $i => $user) {
        $setup = $twoFactor->beginTotp($user);
        $secrets[$i] = $setup['secret'];
        (void) $twoFactor->confirm($user, (new Google2FA)->getCurrentOtp($setup['secret']));
    }
    cache()->flush();

    providerWithBrokenCache();
    $twoFactor = app(TwoFactorAuthentication::class);

    foreach ($users as $i => $user) {
        expect($twoFactor->verifyChallenge($user->fresh(), (new Google2FA)->getCurrentOtp($secrets[$i])))->toBeTrue();
    }
});
