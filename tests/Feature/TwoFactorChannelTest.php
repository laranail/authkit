<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

trait ChannelMethodsEnabled
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.methods.email', true);
        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(ChannelMethodsEnabled::class);

beforeEach(function (): void {
    Notification::fake();

    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => bcrypt($this->password), 'phone' => null]);
});

/** Reads the code out of the faked notification, which is the only place it exists. */
function sentCode(): string
{
    $captured = null;

    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$captured): bool {
        $captured = $notification->code;

        return true;
    });

    expect($captured)->toBeString();

    return (string) $captured;
}

function enrolEmailFactor(User $user, string $password): void
{
    $begin = test()->postJson('api/auth/user/two-factor', ['password' => $password, 'method' => 'email']);
    $begin->assertOk();

    expect($begin->json('data.method'))->toBe('email')
        ->and($begin->json('data.destination_hint'))->toContain('@')
        ->and($begin->json('data.destination_hint'))->not->toBe($user->email);

    test()->postJson('api/auth/user/two-factor/confirm', ['code' => sentCode()])->assertOk();
}

it('enrols an email factor end to end', function (): void {
    $this->actingAs($this->user, 'sanctum');

    $begin = $this->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'email']);
    $begin->assertOk();

    Notification::assertSentOnDemand(OneTimeCode::class);

    // Inert until confirmed, exactly as an unconfirmed TOTP secret is.
    expect(app(TwoFactorAuthentication::class)->enabled($this->user->fresh()))->toBeFalse()
        ->and($this->user->fresh()->two_factor_method)->toBe('email');

    $confirm = $this->postJson('api/auth/user/two-factor/confirm', ['code' => sentCode()]);
    $confirm->assertOk();

    expect($confirm->json('data.recovery_codes'))->toHaveCount(8)
        ->and($this->user->fresh()->two_factor_method)->toBe('email')
        ->and(app(TwoFactorAuthentication::class)->enabled($this->user->fresh()))->toBeTrue();
});

it('refuses an enrolment code as a login code', function (): void {
    $this->actingAs($this->user, 'sanctum');

    $this->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'email'])->assertOk();
    $enrolmentCode = sentCode();

    $this->postJson('api/auth/user/two-factor/confirm', ['code' => $enrolmentCode])->assertOk();

    // A fresh enrolment code, never confirmed, must not satisfy a challenge either.
    expect(app(TwoFactorAuthentication::class)->verifyChallenge($this->user->fresh(), $enrolmentCode))->toBeFalse();
});

it('challenges a channel-enrolled login and completes it with the emailed code', function (): void {
    $this->actingAs($this->user, 'sanctum');
    enrolEmailFactor($this->user, $this->password);
    app('auth')->forgetGuards();

    $login = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password]);

    $login->assertStatus(202);
    expect($login->json('status'))->toBe('mfa_required')
        ->and($login->json('data.method'))->toBe('email')
        ->and($login->json('data.destination_hint'))->toContain('@')
        ->and($login->json('data.code_expires_in'))->toBeInt()
        ->and($login->json('data.resend_available_in'))->toBeInt()
        ->and($login->json('data.token'))->toBeNull();

    $challenge = $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $login->json('data.challenge_token'),
        'code'            => sentCode(),
    ]);

    $challenge->assertOk();
    expect($challenge->json('data.token'))->toBeString();
});

it('omits the channel keys from an authenticator challenge', function (): void {
    $this->user->forceFill([
        'two_factor_method'       => TwoFactorMethod::TOTP->value,
        'two_factor_secret'       => encrypt('secret'),
        'two_factor_confirmed_at' => now(),
    ])->save();

    $login = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password]);

    $login->assertStatus(202);

    // Absent, not null: nothing is sent for TOTP, so there is no destination to hint at.
    expect($login->json('data.method'))->toBe('totp')
        ->and($login->json('data'))->not->toHaveKey('destination_hint')
        ->and($login->json('data'))->not->toHaveKey('code_expires_in');

    Notification::assertNothingSent();
});

it('completes a channel challenge with a recovery code', function (): void {
    $this->actingAs($this->user, 'sanctum');

    $this->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'email'])->assertOk();
    $confirm = $this->postJson('api/auth/user/two-factor/confirm', ['code' => sentCode()]);
    $recovery = $confirm->json('data.recovery_codes');
    app('auth')->forgetGuards();

    $login = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password]);

    // Necessary rather than generous: `disable()` requires factor proof, so without this an
    // account whose mailbox is gone could never disable the factor that locks it out.
    $challenge = $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $login->json('data.challenge_token'),
        'code'            => $recovery[0],
    ]);

    $challenge->assertOk();
    expect($challenge->json('data.token'))->toBeString();
});

it('refuses an SMS enrolment with no destination on the account', function (): void {
    config(['laranail.authkit.two_factor.methods.sms' => true]);
    $this->actingAs($this->user, 'sanctum');

    $response = $this->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'sms']);

    // 422, not 500: a missing destination is configuration the application owns.
    $response->assertStatus(422);
    Notification::assertNothingSent();

    // And no trace: the precondition is checked before the method is written, so a refused
    // enrolment does not leave `show` reporting a method the account does not have.
    expect($this->user->fresh()->two_factor_method)->toBe('none');
});

it('refuses an SMS enrolment with a destination but no registered channel', function (): void {
    config(['laranail.authkit.two_factor.methods.sms' => true]);
    $this->user->forceFill(['phone' => '+254712345678'])->save();
    $this->actingAs($this->user->fresh(), 'sanctum');

    $response = $this->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'sms']);

    $response->assertStatus(422);
    Notification::assertNothingSent();
    expect($this->user->fresh()->two_factor_method)->toBe('none');
});

it('refuses a method that is switched off for enrolment', function (): void {
    config(['laranail.authkit.two_factor.methods.email' => false]);
    $this->actingAs($this->user, 'sanctum');

    $this->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'email'])
        ->assertStatus(422);

    Notification::assertNothingSent();
});

it('refuses a method the enum does not hold', function (): void {
    $this->actingAs($this->user, 'sanctum');

    $this->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'carrier-pigeon'])
        ->assertStatus(422);
});

it('registers the challenge route with the feature switch off', function (): void {
    config(['laranail.authkit.two_factor.enabled' => false]);

    // Not 404. With the route gated, a core-only install answered 202 with a challenge token
    // addressed to a route that did not exist -- fail-closed, but a dead end.
    $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => str_repeat('a', 64), 'code' => '123456'])
        ->assertStatus(422);
});
