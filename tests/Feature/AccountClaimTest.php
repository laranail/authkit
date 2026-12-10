<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Event;
use Workbench\App\Models\VerifyingUser;
use Laravel\Sanctum\PersonalAccessToken;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Models\Passkey;
use Simtabi\Laranail\AuthKit\Events\AccountClaimed;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

// Account pre-hijacking: someone registers in another person's address before they do, never
// verifies it, and plants a way back in. When the address's owner first proves the mailbox -- a
// reset link or an emailed sign-in code -- everything on the account came from whoever registered
// it, so all of it goes. Each test below plants the same set and proves one route.

trait ClaimEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.passwordless.enabled', true);
        $app['config']->set('auth.providers.users.model', VerifyingUser::class);
        $app['config']->set('session.driver', 'database');
    }
}

uses(ClaimEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();
});

function claimAccount(string $class = VerifyingUser::class, bool $verified = false): User
{
    expect(TestCredentials::password('squatter'))->not->toBe(TestCredentials::password('owner'));

    /** @var User $user */
    $user = $class::query()->create([
        'name'     => 'Ama Mensah',
        'email'    => 'ama@example.com',
        'password' => TestCredentials::password('squatter'),
    ]);

    if ($verified) {
        $user->forceFill(['email_verified_at' => now()])->save();
    }

    return $user;
}

/** What a pre-registrant could have added before the guard on enrolment existed. */
function plantSignInMethods(User $user): void
{
    $user->createToken('planted');

    // Without events: the passkey model now refuses an unverified owner, and this row stands for
    // one written before it did.
    Passkey::withoutEvents(fn () => $user->passkeys()->create([
        'name'          => 'Planted key',
        'credential_id' => 'planted-' . $user->getKey(),
        'credential'    => [],
    ]));

    $user->forceFill([
        'two_factor_method'         => 'totp',
        'two_factor_secret'         => Crypt::encryptString(TestCredentials::secret('factor')),
        'two_factor_recovery_codes' => Crypt::encryptString(json_encode(['recovery-one'])),
        'two_factor_confirmed_at'   => now(),
        'remember_token'            => TestCredentials::secret('remember'),
    ])->save();

    DB::table('sessions')->insert([
        'id'            => 'squatter-laptop',
        'user_id'       => $user->getKey(),
        'ip_address'    => '10.0.0.9',
        'user_agent'    => 'Squatter/1.0',
        'payload'       => '',
        'last_activity' => time(),
    ]);
}

function expectNothingPlanted(User $user): void
{
    $fresh = $user->fresh();

    expect($fresh->passkeys()->count())->toBe(0)
        ->and($fresh->two_factor_secret)->toBeNull()
        ->and($fresh->two_factor_recovery_codes)->toBeNull()
        ->and($fresh->two_factor_confirmed_at)->toBeNull()
        ->and((string) $fresh->two_factor_method)->toBe('none')
        ->and($fresh->remember_token)->toBeNull()
        ->and(PersonalAccessToken::query()->where('name', 'planted')->count())->toBe(0)
        ->and(DB::table('sessions')->where('id', 'squatter-laptop')->count())->toBe(0)
        ->and($fresh->email_verified_at)->not->toBeNull()
        ->and(Hash::check(TestCredentials::password('squatter'), $fresh->password))->toBeFalse();
}

function claimReset(User $user): void
{
    app(ResetUserPassword::class)->reset($user, [
        'password'              => TestCredentials::password('owner'),
        'password_confirmation' => TestCredentials::password('owner'),
    ]);
}

it('removes every sign-in method a pre-registrant added when the owner resets the password', function (): void {
    $user = claimAccount();
    plantSignInMethods($user);

    claimReset($user);

    expectNothingPlanted($user);
    expect(Hash::check(TestCredentials::password('owner'), $user->fresh()->password))->toBeTrue();
});

it('claims an unverified account signed in by an emailed code, so a planted factor no longer stands in the way', function (): void {
    $user = claimAccount();
    plantSignInMethods($user);

    $start = $this->postJson('api/auth/passwordless/start', ['email' => 'ama@example.com', 'channel' => 'email'])->assertStatus(202);

    $code = null;
    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$code): bool {
        $code = $notification->code;

        return true;
    });

    // 200 with a token, not 202: the TOTP factor on this account was the pre-registrant's.
    $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $start->json('data.challenge_token'),
        'code'            => (string) $code,
    ])->assertOk()->assertJsonPath('status', 'success');

    expectNothingPlanted($user);
});

it('dispatches AccountClaimed naming the proof', function (): void {
    Event::fake([AccountClaimed::class]);
    $user = claimAccount();

    claimReset($user);

    Event::assertDispatched(AccountClaimed::class, fn (AccountClaimed $event): bool => $event->userType === VerifyingUser::class
        && $event->userId === (string) $user->getKey()
        && $event->proof === 'password_reset');
});

it('keeps the passkey and second factor of a verified account through a reset', function (): void {
    Event::fake([AccountClaimed::class]);
    $user = claimAccount(verified: true);
    plantSignInMethods($user);

    claimReset($user);

    $fresh = $user->fresh();
    expect($fresh->passkeys()->count())->toBe(1)
        ->and($fresh->two_factor_confirmed_at)->not->toBeNull()
        ->and((string) $fresh->two_factor_method)->toBe('totp');
    Event::assertNotDispatched(AccountClaimed::class);
});

it('leaves an application that does not verify addresses as it was', function (): void {
    // `User` does not implement MustVerifyEmail: nothing about its addresses is ever proven, so
    // nothing marks one as unproven either, and a reset behaves exactly as before.
    config(['auth.providers.users.model' => User::class]);
    Event::fake([AccountClaimed::class]);
    $user = claimAccount(User::class);
    plantSignInMethods($user);

    claimReset($user);

    expect($user->fresh()->passkeys()->count())->toBe(1)
        ->and($user->fresh()->email_verified_at)->toBeNull();
    Event::assertNotDispatched(AccountClaimed::class);
});
