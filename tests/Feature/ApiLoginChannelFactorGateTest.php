<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

/**
 * G1. `enabled()` reads no configuration, and this is the case that pins it.
 *
 * Both switches are off: the feature flag, and the method's own enrolment gate. Neither may waive a
 * factor the account has already confirmed. A flag that can is the regression
 * `Api\LoginController::apiPassed()`'s comment documents for TOTP, and a `methods.*` read inside
 * `enabled()` is the same bug wearing a new mask -- one typo away, for someone who thinks they are
 * tidying.
 *
 * Switching a method off is meant to stop new enrolments. If it also waived existing ones, turning
 * `methods.email` off would silently drop the second factor for every account already using it.
 */
trait ChannelFactorWithEverythingOff
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', false);
        $app['config']->set('laranail.authkit.two_factor.methods.email', false);
        $app['config']->set('laranail.authkit.two_factor.methods.sms', false);
    }
}

uses(ChannelFactorWithEverythingOff::class);

beforeEach(function (): void {
    Notification::fake();

    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => bcrypt($this->password)]);

    // Confirmed by hand: with both switches off, the enrolment endpoints are gone -- which is what
    // a feature switch should do, and exactly why the state has to be reachable another way.
    $this->user->forceFill([
        'two_factor_method'       => TwoFactorMethod::EMAIL->value,
        'two_factor_confirmed_at' => now(),
    ])->save();

    expect(app(TwoFactorAuthentication::class)->enabled($this->user->fresh()))->toBeTrue();
});

it('challenges a confirmed email factor with the feature flag and the method both off', function (): void {
    $response = $this->postJson('api/auth/login', [
        'email'    => $this->user->email,
        'password' => $this->password,
    ]);

    $response->assertStatus(202);
    expect($response->json('status'))->toBe('mfa_required')
        ->and($response->json('data.challenge_token'))->toBeString()
        ->and($response->json('data.method'))->toBe('email');
});

it('issues no API token on the password alone to a channel-enrolled user', function (): void {
    $response = $this->postJson('api/auth/login', [
        'email'    => $this->user->email,
        'password' => $this->password,
    ]);

    // The whole point, and asserted over the serialised body rather than a known key: a bearer
    // token anywhere in this response is the defect, whatever the status code says.
    $flat = (string) json_encode($response->json());

    expect($response->json('data.token'))->toBeNull()
        ->and($response->json('data.access_token'))->toBeNull()
        ->and($flat)->not->toContain('plainTextToken')
        ->and($flat)->not->toContain('access_token');
});

it('still answers the challenge route, which is not gated on the flag', function (): void {
    $login = $this->postJson('api/auth/login', [
        'email'    => $this->user->email,
        'password' => $this->password,
    ]);

    // Not 404. A challenge token addressed to a route that does not exist is a dead end the user
    // cannot escape -- fail-closed, but still a defect.
    $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $login->json('data.challenge_token'),
        'code'            => '000000',
    ])->assertStatus(422);
});
