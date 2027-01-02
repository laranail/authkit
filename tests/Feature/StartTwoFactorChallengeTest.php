<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Actions\StartTwoFactorChallenge;

// The action a non-password sign-in uses to stop at the challenge. Until `Api\LoginController`
// delegates to it, these tests hold its body equal to the password login's, so a client answers
// either the same way.

trait StartChallengeEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(StartChallengeEnvironment::class);

beforeEach(fn () => Notification::fake());

function challengeAccount(TwoFactorMethod $method): User
{
    $user = User::factory()->create(['password' => bcrypt(TestCredentials::password())]);
    $user->forceFill([
        'two_factor_method'       => $method->value,
        'two_factor_secret'       => $method === TwoFactorMethod::TOTP ? Crypt::encryptString(TestCredentials::secret('factor')) : null,
        'two_factor_confirmed_at' => now(),
    ])->save();

    return $user->fresh();
}

it('answers with the same keys as a password sign-in', function (TwoFactorMethod $method): void {
    $user = challengeAccount($method);

    $login = $this->postJson('api/auth/login', ['email' => $user->email, 'password' => TestCredentials::password()])
        ->assertStatus(202)
        ->json('data');

    // A second send inside the cooldown is refused and leaves the channel keys out, so the action
    // is measured on its own account.
    $started = app(StartTwoFactorChallenge::class)->execute(challengeAccount($method), 'web');

    expect(array_keys($started))->toEqualCanonicalizing(array_keys($login))
        ->and($started['method'])->toBe($login['method'])
        ->and($started['challenge_token'])->toBeString()->not->toBe($login['challenge_token']);
})->with([TwoFactorMethod::TOTP, TwoFactorMethod::EMAIL]);

it('issues a challenge the challenge endpoint accepts', function (): void {
    $user = challengeAccount(TwoFactorMethod::EMAIL);

    $started = app(StartTwoFactorChallenge::class)->execute($user, 'web');

    $code = null;
    Notification::assertSentOnDemand(OneTimeCode::class, function ($notification) use (&$code): bool {
        $code = $notification->code;

        return true;
    });

    $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => $started['challenge_token'], 'code' => (string) $code])
        ->assertOk()
        ->assertJsonPath('status', 'success');
});
