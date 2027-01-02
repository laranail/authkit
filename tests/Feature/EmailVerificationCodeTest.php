<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Verified;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Workbench\App\Models\VerifyingUser;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;

// A code verifies the signed-in account's address beside the signed link, for a person reading the
// mail on another device or behind a scanner that opens links first.

trait VerificationCodeEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('auth.providers.users.model', VerifyingUser::class);
    }
}

uses(VerificationCodeEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();

    $this->user = VerifyingUser::query()->create([
        'name'     => 'Akosua Darko',
        'email'    => 'akosua@example.com',
        'password' => TestCredentials::password(),
    ]);
    $this->token = $this->user->createToken('device')->plainTextToken;
});

function sentVerificationCode(?string &$to = null): string
{
    $captured = '';

    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification, array $channels, object $notifiable) use (&$captured, &$to): bool {
        $captured = $notification->code;
        $to = $notifiable->routes['mail'] ?? null;

        return true;
    });

    return $captured;
}

it('sends a code to the address being verified, and verifies with it', function (): void {
    Event::fake([Verified::class]);

    $this->withToken($this->token)->postJson('api/auth/email/verification-code')
        ->assertStatus(202)
        ->assertJsonStructure(['data' => ['destination_hint', 'code_expires_in', 'resend_available_in']]);

    $code = sentVerificationCode($to);
    expect($to)->toBe('akosua@example.com');

    $this->withToken($this->token)->postJson('api/auth/email/verify/code', ['code' => $code])
        ->assertOk()
        ->assertJsonPath('data.message', __('laranail/authkit::messages.email_verified'));

    expect($this->user->fresh()->hasVerifiedEmail())->toBeTrue();
    Event::assertDispatchedTimes(Verified::class, 1);
});

it('sends to the address being verified even when the two-factor email reads another attribute', function (): void {
    config(['laranail.authkit.two_factor.destinations.email' => 'name']);

    $this->withToken($this->token)->postJson('api/auth/email/verification-code')->assertStatus(202);

    sentVerificationCode($to);
    expect($to)->toBe('akosua@example.com');
});

it('refuses a wrong code and leaves the address unverified', function (): void {
    $this->withToken($this->token)->postJson('api/auth/email/verification-code')->assertStatus(202);
    $code = sentVerificationCode();

    $this->withToken($this->token)->postJson('api/auth/email/verify/code', ['code' => $code === '000000' ? '111111' : '000000'])
        ->assertUnprocessable()
        ->assertJsonValidationErrors('code');

    expect($this->user->fresh()->hasVerifiedEmail())->toBeFalse();
});

it('refuses a code minted for another step', function (): void {
    $other = app(OneTimeCodesInterface::class)->generate(
        app(OneTimeCodeIdentity::class)->for($this->user, OneTimeCodePurpose::PasswordConfirmation, TwoFactorMethod::EMAIL),
    )->token;

    $this->withToken($this->token)->postJson('api/auth/email/verify/code', ['code' => $other])->assertUnprocessable();

    expect($this->user->fresh()->hasVerifiedEmail())->toBeFalse();
});

it('verifies without claiming: the account keeps its password', function (): void {
    $this->withToken($this->token)->postJson('api/auth/email/verification-code')->assertStatus(202);
    $this->withToken($this->token)->postJson('api/auth/email/verify/code', ['code' => sentVerificationCode()])->assertOk();

    expect(Hash::check(TestCredentials::password(), $this->user->fresh()->password))->toBeTrue();
});

it('sends nothing to an address that is already verified', function (): void {
    $this->user->forceFill(['email_verified_at' => now()])->save();

    $this->withToken($this->token)->postJson('api/auth/email/verification-code')
        ->assertOk()
        ->assertJsonPath('data.message', __('laranail/authkit::messages.email_already_verified'));

    Notification::assertNothingSent();
});
