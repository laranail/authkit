<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\FixedPasswordOrigin;

// An account a provider created has no password of its own, so it could not confirm one to delete
// itself or to connect a second provider. An emailed code confirms in its place.

trait ConfirmationByCodeEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(ConfirmationByCodeEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();
    // A provider-created account: its password was generated, never chosen.
    app()->instance(ChosenPasswordsInterface::class, new FixedPasswordOrigin(false));

    $this->user = User::factory()->create(['email' => 'yaw@example.com', 'password' => TestCredentials::password()]);
    $this->token = $this->user->createToken('device')->plainTextToken;
});

function sentConfirmationCode(): string
{
    $captured = '';

    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$captured): bool {
        $captured = $notification->code;

        return true;
    });

    return $captured;
}

it('emails a code to the account\'s own address and masks it in the answer', function (): void {
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password/code')
        ->assertStatus(202)
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertJsonPath('data.destination_hint', fn (string $hint): bool => $hint !== 'yaw@example.com' && str_contains($hint, '@'));

    expect(sentConfirmationCode())->not->toBe('');
});

it('confirms with the emailed code, and the confirmation is fresh afterwards', function (): void {
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password/code')->assertStatus(202);

    $this->withToken($this->token)->getJson('api/auth/user/confirm-password')->assertJsonPath('data.confirmed', false);

    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => sentConfirmationCode()])
        ->assertOk()
        ->assertJsonPath('data.confirmed', true);

    $this->withToken($this->token)->getJson('api/auth/user/confirm-password')->assertJsonPath('data.confirmed', true);
});

it('refuses a wrong code and a code that was already used', function (): void {
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password/code')->assertStatus(202);
    $code = sentConfirmationCode();

    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $code === '000000' ? '111111' : '000000'])
        ->assertUnprocessable()
        ->assertJsonValidationErrors('code');

    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $code])->assertOk();
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $code])->assertUnprocessable();
});

it('refuses a code minted for another step, and another account\'s code', function (): void {
    $codes = app(OneTimeCodesInterface::class);
    $identity = app(OneTimeCodeIdentity::class);

    $enrolment = $codes->generate($identity->for($this->user, OneTimeCodePurpose::TwoFactorEnrolment, TwoFactorMethod::EMAIL))->token;
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $enrolment])->assertUnprocessable();

    $other = User::factory()->create(['email' => 'abena@example.com']);
    $theirs = $codes->generate($identity->for($other, OneTimeCodePurpose::PasswordConfirmation, TwoFactorMethod::EMAIL))->token;
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $theirs])->assertUnprocessable();

    // The positive case, so the two refusals above are not a store that refuses everything.
    $mine = $codes->generate($identity->for($this->user, OneTimeCodePurpose::PasswordConfirmation, TwoFactorMethod::EMAIL))->token;
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $mine])->assertOk();
});

it('never feeds the account lockout with a wrong code', function (): void {
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password/code')->assertStatus(202);
    $code = sentConfirmationCode();

    foreach (range(1, 4) as $attempt) {
        $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $code === '000000' ? '111111' : '000000']);
    }

    expect(app(AccountLockoutInterface::class)->retryAfter($this->user, 'web'))->toBe(0);
});

it('still confirms with the password, as before', function (): void {
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])
        ->assertOk()
        ->assertJsonPath('data.confirmed', true);
});

it('asks for one of the password or a code', function (): void {
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', [])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['password', 'code']);
});

it('refuses an emailed code for an account whose password is chosen, or not known to be generated', function (?bool $chosen): void {
    app()->instance(ChosenPasswordsInterface::class, new FixedPasswordOrigin($chosen));
    $identity = app(OneTimeCodeIdentity::class);
    $code = app(OneTimeCodesInterface::class)->generate($identity->for($this->user, OneTimeCodePurpose::PasswordConfirmation, TwoFactorMethod::EMAIL))->token;

    $this->withToken($this->token)->postJson('api/auth/user/confirm-password/code')
        ->assertUnprocessable()
        ->assertJsonValidationErrors('code');
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => $code])
        ->assertUnprocessable()
        ->assertJsonValidationErrors('code');
    $this->withToken($this->token)->getJson('api/auth/user/confirm-password')->assertJsonPath('data.confirmed', false);
    $this->withToken($this->token)->postJson('api/auth/user/lock')->assertSuccessful();
    $this->withToken($this->token)->postJson('api/auth/user/unlock', ['code' => $code])->assertUnprocessable();

    Notification::assertNothingSent();
})->with(['chosen' => [true], 'not known' => [null]]);

it('allows an emailed code to an account with no password at all', function (): void {
    app()->instance(ChosenPasswordsInterface::class, new FixedPasswordOrigin(null));
    User::query()->whereKey($this->user->getKey())->toBase()->update(['password' => '']);

    $this->withToken($this->token)->postJson('api/auth/user/confirm-password/code')->assertStatus(202);
});

it('allows an emailed code to every account when the restriction is switched off', function (): void {
    app()->instance(ChosenPasswordsInterface::class, new FixedPasswordOrigin(true));
    config()->set('laranail.authkit.password_confirmation.restrict_email_code', false);

    $this->withToken($this->token)->postJson('api/auth/user/confirm-password/code')->assertStatus(202);
    $this->withToken($this->token)->postJson('api/auth/user/confirm-password', ['code' => sentConfirmationCode()])->assertOk();
});
