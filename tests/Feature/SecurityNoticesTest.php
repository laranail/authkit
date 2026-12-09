<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passkeys\Events\PasskeyDeleted;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Models\Passkey;
use Laravel\Passkeys\Events\PasskeyRegistered;
use Illuminate\Notifications\AnonymousNotifiable;
use Simtabi\Laranail\AuthKit\Enums\SecurityChange;
use Simtabi\Laranail\AuthKit\Services\EmailChange;
use Simtabi\Laranail\AuthKit\Events\PasswordUpdated;
use Simtabi\Laranail\AuthKit\Events\RecoveryCodeUsed;
use Simtabi\Laranail\AuthKit\Events\TwoFactorEnabled;
use Simtabi\Laranail\AuthKit\Events\TwoFactorDisabled;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Events\RecoveryCodesRegenerated;
use Simtabi\Laranail\AuthKit\Notifications\VerifyEmailChange;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;
use Simtabi\Laranail\AuthKit\Notifications\AccountSecurityChanged;
use Illuminate\Contracts\Notifications\Dispatcher as NotificationDispatcher;

/**
 * NIST SP 800-63B-4 asks for a notice when an authenticator is bound or removed and when an
 * account is recovered. These notices are on by default.
 */
trait SecurityNoticesEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(SecurityNoticesEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
});

function noticeSentFor(User $user, SecurityChange $change): void
{
    Notification::assertSentTo($user, AccountSecurityChanged::class, fn (AccountSecurityChanged $notice): bool => $notice->change === $change);
}

it('sends a notice for every event that changes how the account signs in', function (Closure $event, SecurityChange $change): void {
    app(Dispatcher::class)->dispatch($event($this->user));

    noticeSentFor($this->user, $change);
    Notification::assertSentToTimes($this->user, AccountSecurityChanged::class, 1);
})->with([
    'password changed'    => [fn (User $u) => new PasswordUpdated($u::class, (string) $u->getKey(), 'update'), SecurityChange::PASSWORD_CHANGED],
    'password reset'      => [fn (User $u) => new PasswordUpdated($u::class, (string) $u->getKey(), 'reset'), SecurityChange::PASSWORD_RESET],
    'two-factor on'       => [fn (User $u) => new TwoFactorEnabled($u::class, (string) $u->getKey()), SecurityChange::TWO_FACTOR_ENABLED],
    'two-factor off'      => [fn (User $u) => new TwoFactorDisabled($u::class, (string) $u->getKey()), SecurityChange::TWO_FACTOR_DISABLED],
    'codes regenerated'   => [fn (User $u) => new RecoveryCodesRegenerated($u::class, (string) $u->getKey()), SecurityChange::RECOVERY_CODES_REGENERATED],
    'recovery code spent' => [fn (User $u) => new RecoveryCodeUsed($u::class, (string) $u->getKey(), 7), SecurityChange::RECOVERY_CODE_USED],
    'passkey added'       => [fn (User $u) => new PasskeyRegistered($u, new Passkey), SecurityChange::PASSKEY_ADDED],
    'passkey removed'     => [fn (User $u) => new PasskeyDeleted($u, new Passkey), SecurityChange::PASSKEY_REMOVED],
]);

it('reads a line for every change, so no notice arrives blank', function (SecurityChange $change): void {
    $mail = (new AccountSecurityChanged($change))->toMail($this->user);

    expect($mail->introLines[0])->not->toStartWith('laranail/authkit::');
})->with(SecurityChange::cases());

it('tells the account when a password changes over the API', function (): void {
    $token = $this->user->createToken('phone')->plainTextToken;

    $this->withToken($token)->putJson('api/auth/user/password', [
        'current_password'      => TestCredentials::password(),
        'password'              => TestCredentials::password('replacement'),
        'password_confirmation' => TestCredentials::password('replacement'),
    ])->assertOk();

    noticeSentFor($this->user, SecurityChange::PASSWORD_CHANGED);
});

it('tells the account when a recovery code is spent at the challenge', function (): void {
    $twoFactor = app(TwoFactorAuthentication::class);
    $this->user->forceFill([
        'two_factor_secret'       => encrypt(str_repeat('A', 32)),
        'two_factor_method'       => 'totp',
        'two_factor_confirmed_at' => now(),
    ])->save();
    $codes = $twoFactor->rotateRecoveryCodes($this->user);
    Notification::fake();

    expect($twoFactor->verifyChallenge($this->user->fresh(), $codes[0]))->toBeTrue();

    noticeSentFor($this->user, SecurityChange::RECOVERY_CODE_USED);
});

it('tells the replaced address, not the new one, when the email changes', function (): void {
    $user = User::factory()->create(['email' => 'old@example.test']);
    $changes = app(EmailChange::class);
    $changes->request($user, 'new@example.test');
    $notification = Notification::sent(new AnonymousNotifiable, VerifyEmailChange::class)->last();
    parse_str(parse_url($notification->url, PHP_URL_QUERY), $query);

    $changes->confirm($user, $query['token']);

    Notification::assertSentOnDemand(
        AccountSecurityChanged::class,
        fn (AccountSecurityChanged $notice, array $channels, AnonymousNotifiable $to): bool => $notice->change === SecurityChange::EMAIL_CHANGED
            && $to->routes['mail'] === 'old@example.test',
    );
    Notification::assertNotSentTo($user, AccountSecurityChanged::class);
});

it('sends nothing with the switch off', function (): void {
    config(['laranail.authkit.security_notices.enabled' => false]);

    app(Dispatcher::class)->dispatch(new TwoFactorDisabled($this->user::class, (string) $this->user->getKey()));

    Notification::assertNothingSent();
});

it('keeps a change that succeeded when its notice cannot be sent, and reports why', function (): void {
    Exceptions::fake();
    app()->instance(NotificationDispatcher::class, new class implements NotificationDispatcher
    {
        public function send($notifiables, $notification): void
        {
            throw new RuntimeException('mail transport down');
        }

        public function sendNow($notifiables, $notification, ?array $channels = null): void
        {
            throw new RuntimeException('mail transport down');
        }
    });
    $token = $this->user->createToken('phone')->plainTextToken;

    $this->withToken($token)->putJson('api/auth/user/password', [
        'current_password'      => TestCredentials::password(),
        'password'              => TestCredentials::password('replacement'),
        'password_confirmation' => TestCredentials::password('replacement'),
    ])->assertOk();

    expect(Hash::check(TestCredentials::password('replacement'), $this->user->fresh()->password))->toBeTrue();
    Exceptions::assertReported(fn (RuntimeException $e): bool => $e->getMessage() === 'mail transport down');
});
