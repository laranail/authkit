<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\FixedPasswordOrigin;

// A locked session is unlocked by proving it is still its holder. An account with no password of
// its own -- one a provider created -- proves it with an emailed code. And an account may ask to lock
// sooner than the application does, never later.

trait SessionUnlockByCodeEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.sessions.idle_lock_minutes', 15);
    }
}

uses(SessionUnlockByCodeEnvironment::class);

function lockedClient(TestCase $test, string $token): TestCase
{
    app('auth')->forgetGuards();

    return $test->withToken($token);
}

function sentUnlockCode(): string
{
    $captured = '';

    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$captured): bool {
        $captured = $notification->code;

        return true;
    });

    return $captured;
}

beforeEach(function (): void {
    Notification::fake();
    // A provider-created account: only a passwordless one unlocks with a code.
    app()->instance(ChosenPasswordsInterface::class, new FixedPasswordOrigin(false));
    cache()->flush();

    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $this->token = $this->user->createToken('phone')->plainTextToken;
});

it('unlocks a locked token with an emailed code', function (): void {
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(16)->minutes();
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);

    // The confirmation routes are behind the lock, so the code is asked for from the lock group.
    lockedClient($this, $this->token)->postJson('api/auth/user/confirm-password/code')->assertStatus(423);
    lockedClient($this, $this->token)->postJson('api/auth/user/unlock/code')->assertStatus(202);

    lockedClient($this, $this->token)->postJson('api/auth/user/unlock', ['code' => sentUnlockCode()])->assertOk();
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
});

it('stays locked after a wrong code', function (): void {
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(16)->minutes();
    lockedClient($this, $this->token)->postJson('api/auth/user/unlock/code')->assertStatus(202);
    $code = sentUnlockCode();

    lockedClient($this, $this->token)->postJson('api/auth/user/unlock', ['code' => $code === '000000' ? '111111' : '000000'])
        ->assertUnprocessable()
        ->assertJsonValidationErrors('code');

    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);
});

it('locks sooner when the account asks to, and never later', function (): void {
    config(['laranail.authkit.sessions.idle_lock_attribute' => 'session_idle_minutes']);

    $this->user->forceFill(['session_idle_minutes' => 5])->save();
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(6)->minutes();
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);

    $other = User::factory()->create(['session_idle_minutes' => 600]);
    $token = $other->createToken('laptop')->plainTextToken;
    lockedClient($this, $token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(16)->minutes();
    lockedClient($this, $token)->getJson('api/auth/user/tokens')->assertStatus(423);
});

it('keeps the application\'s lock while no attribute is named', function (): void {
    $this->user->forceFill(['session_idle_minutes' => 5])->save();
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(6)->minutes();

    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
});

it('lets an account lock itself with no application timeout, once the application allows it', function (): void {
    config([
        'laranail.authkit.sessions.idle_lock_minutes'   => null,
        'laranail.authkit.sessions.idle_lock_attribute' => 'session_idle_minutes',
    ]);
    $this->user->forceFill(['session_idle_minutes' => 5])->save();

    // Not allowed: as before, no application timeout means no lock at all.
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(6)->minutes();
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();

    config(['laranail.authkit.sessions.idle_lock_by_account_alone' => true]);
    $this->travel(6)->minutes();
    lockedClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);

    // An account that chose nothing is never locked.
    $never = User::factory()->create();
    $token = $never->createToken('laptop')->plainTextToken;
    lockedClient($this, $token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(600)->minutes();
    lockedClient($this, $token)->getJson('api/auth/user/tokens')->assertOk();
});
