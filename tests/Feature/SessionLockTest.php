<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Laravel\Sanctum\PersonalAccessToken;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Events\SessionLocked;
use Simtabi\Laranail\AuthKit\Events\TokensRevoked;
use Simtabi\Laranail\AuthKit\Events\SessionUnlocked;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

trait SessionLockEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(SessionLockEnvironment::class);

function sessionClient(TestCase $test, string $token): TestCase
{
    app('auth')->forgetGuards();

    return $test->withToken($token);
}

beforeEach(function (): void {
    expect(TestCredentials::password('wrong'))->not->toBe(TestCredentials::password());

    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $this->token = $this->user->createToken('phone')->plainTextToken;
});

it('changes nothing until a session setting is set', function (): void {
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();

    $this->travel(400)->days();

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
});

it('locks an idle token without signing it out, and the password unlocks it', function (): void {
    Event::fake([SessionLocked::class, SessionUnlocked::class]);
    config(['laranail.authkit.sessions.idle_lock_minutes' => 15]);

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(16)->minutes();

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')
        ->assertStatus(423)->assertJsonPath('data.reason', 'session_locked');

    // Still signed in: the account can be read, and the lock asked about.
    sessionClient($this, $this->token)->getJson('api/auth/user')->assertOk();
    sessionClient($this, $this->token)->getJson('api/auth/user/lock')->assertOk()->assertJsonPath('data.locked', true);
    expect(PersonalAccessToken::query()->count())->toBe(1);

    sessionClient($this, $this->token)->postJson('api/auth/user/unlock', ['password' => TestCredentials::password()])
        ->assertOk()->assertJsonPath('data.locked', false);
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();

    Event::assertDispatched(SessionLocked::class, static fn (SessionLocked $event): bool => $event->reason === 'idle');
    Event::assertDispatched(SessionUnlocked::class);
});

it('measures idleness from the last request, not from sign-in', function (): void {
    config(['laranail.authkit.sessions.idle_lock_minutes' => 15]);

    foreach (range(1, 4) as $step) {
        sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
        $this->travel(10)->minutes();
    }

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
});

it('locks on request, one token only', function (): void {
    $laptop = $this->user->createToken('laptop')->plainTextToken;

    sessionClient($this, $this->token)->postJson('api/auth/user/lock')->assertOk()->assertJsonPath('data.locked', true);

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);
    sessionClient($this, $laptop)->getJson('api/auth/user/tokens')->assertOk();
});

it('counts a wrong unlock password toward account lockout', function (): void {
    config(['laranail.authkit.lockout.max_attempts' => 2]);
    sessionClient($this, $this->token)->postJson('api/auth/user/lock')->assertOk();

    sessionClient($this, $this->token)->postJson('api/auth/user/unlock', ['password' => TestCredentials::password('wrong')])
        ->assertStatus(422)->assertJsonValidationErrors('password');
    sessionClient($this, $this->token)->postJson('api/auth/user/unlock', ['password' => TestCredentials::password('wrong')])
        ->assertStatus(429);

    // The account is locked until a password reset, so the right password no longer unlocks.
    sessionClient($this, $this->token)->postJson('api/auth/user/unlock', ['password' => TestCredentials::password()])
        ->assertStatus(429);
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);
});

it('keeps a lock when the cache is cleared', function (): void {
    sessionClient($this, $this->token)->postJson('api/auth/user/lock')->assertOk();

    Cache::flush();

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);
});

it('ends a token past its absolute lifetime, counted from when it was issued', function (): void {
    Event::fake([TokensRevoked::class]);
    config(['laranail.authkit.sessions.absolute_lifetime_minutes' => 60]);

    // First used 50 minutes after it was issued: the clock started at issue, not at first use.
    $this->travel(50)->minutes();
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(11)->minutes();

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')
        ->assertUnauthorized()->assertJsonPath('data.reason', 'session_expired');

    expect(PersonalAccessToken::query()->count())->toBe(0);
    Event::assertDispatched(TokensRevoked::class, static fn (TokensRevoked $event): bool => $event->scope === 'expired');
});

it('will not let a password extend an absolute lifetime', function (): void {
    config(['laranail.authkit.sessions.absolute_lifetime_minutes' => 60]);
    sessionClient($this, $this->token)->postJson('api/auth/user/lock')->assertOk();
    $this->travel(61)->minutes();

    sessionClient($this, $this->token)->postJson('api/auth/user/unlock', ['password' => TestCredentials::password()])
        ->assertUnauthorized()->assertJsonPath('data.reason', 'session_expired');

    expect(PersonalAccessToken::query()->count())->toBe(0);
});

it('revokes the least recently used tokens beyond the cap', function (): void {
    Event::fake([TokensRevoked::class]);
    config(['laranail.authkit.sessions.max_per_account' => 2]);

    $laptop = $this->user->createToken('laptop')->plainTextToken;
    $this->travel(1)->minutes();
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();  // the phone is the one in use
    $this->travel(1)->minutes();

    $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => TestCredentials::password()])->assertOk();

    expect($this->user->tokens()->pluck('name')->sort()->values()->all())->toBe(['api-login', 'phone'])
        ->and(PersonalAccessToken::findToken($laptop))->toBeNull();
    Event::assertDispatched(TokensRevoked::class, static fn (TokensRevoked $event): bool => $event->scope === 'evicted');
});

it('forgets a token\'s state when it logs out and when the account is deleted', function (): void {
    $table = (string) config('laranail.authkit.sessions.table');
    sessionClient($this, $this->token)->postJson('api/auth/user/lock')->assertOk();
    expect(DB::table($table)->count())->toBe(1);

    sessionClient($this, $this->token)->postJson('api/auth/logout')->assertOk();
    expect(DB::table($table)->count())->toBe(0);

    $other = $this->user->createToken('laptop')->plainTextToken;
    sessionClient($this, $other)->postJson('api/auth/user/lock')->assertOk();
    app(Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface::class)->forget($this->user);

    expect(DB::table($table)->count())->toBe(0);
});

it('keeps no token or session id, only digests and the owning account', function (): void {
    sessionClient($this, $this->token)->postJson('api/auth/user/lock')->assertOk();

    $row = (array) DB::table((string) config('laranail.authkit.sessions.table'))->first();
    [$id, $secret] = explode('|', $this->token, 2);

    expect(array_keys($row))->toBe(['credential_key', 'account_key', 'started_at', 'last_active_at', 'locked_at', 'accountable_type', 'accountable_id'])
        ->and(json_encode($row))->not->toContain($secret)
        ->and($row['credential_key'])->toMatch('/^[0-9a-f]{64}$/');
});

it('locks a browser session too, and the lock survives a session id rotation', function (): void {
    config(['laranail.authkit.sessions.idle_lock_minutes' => 15]);
    Route::middleware(['web', 'auth', AuthKit::unlockedMiddleware()])->get('/_test/dashboard', static fn (): string => 'ok');
    Route::middleware(['web', 'auth'])->get('/_test/rotate', static function (): string {
        request()->session()->regenerate();

        return 'rotated';
    });

    $this->actingAs($this->user)->get('/_test/dashboard')->assertOk();
    $this->travel(16)->minutes();
    $this->get('/_test/dashboard')->assertStatus(423);

    $this->get('/_test/rotate')->assertOk();
    $this->get('/_test/dashboard')->assertStatus(423);
});

it('fails closed when the state table is missing', function (): void {
    $table = (string) config('laranail.authkit.sessions.table');
    Illuminate\Support\Facades\Schema::drop($table);
    $this->withoutExceptionHandling();

    try {
        sessionClient($this, $this->token)->getJson('api/auth/user/tokens');
        $this->fail('A route that checks the session lock must refuse when it cannot check.');
    } catch (RuntimeException $exception) {
        // A QueryException is a RuntimeException whose message names the table too, so the raw
        // error would pass a looser assertion. Only the translated one names the remedy.
        expect($exception)->not->toBeInstanceOf(Illuminate\Database\QueryException::class)
            ->and($exception->getMessage())->toContain("[{$table}], which does not exist")
            ->and($exception->getMessage())->toContain('laranail::authkit-session-migrations')
            ->and($exception->getPrevious())->toBeInstanceOf(Illuminate\Database\QueryException::class);
    }
});

it('ends the least recently active browsers beyond the cap when a browser signs in', function (): void {
    config(['laranail.authkit.sessions.max_per_account' => 2, 'session.driver' => 'database']);

    foreach (['old' => 300, 'older' => 600, 'recent' => 60] as $id => $age) {
        DB::table('sessions')->insert([
            'id'         => $id, 'user_id' => $this->user->getKey(), 'ip_address' => '10.0.0.1',
            'user_agent' => 'Browser/1.0', 'payload' => '', 'last_activity' => now()->getTimestamp() - $age,
        ]);
    }

    event(new Illuminate\Auth\Events\Login('web', $this->user, false));

    // Room is left for the browser signing in now, whose row is written when its request ends.
    expect(DB::table('sessions')->pluck('id')->all())->toBe(['recent']);
});

it('counts idleness from issue for a token not used since', function (): void {
    config(['laranail.authkit.sessions.idle_lock_minutes' => 15]);
    $this->travel(16)->minutes();

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);
});

function browserRoutes(): void
{
    Route::middleware(['web'])->get('/_test/sign-in/{id}', static function (string $id): string {
        auth()->guard('web')->login(User::query()->findOrFail($id));

        return 'signed in';
    });
    Route::middleware(['web', 'auth'])->get('/_test/lock', static function (): string {
        app(Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface::class)->lock(request());

        return 'locked';
    });
    Route::middleware(['web', 'auth', AuthKit::unlockedMiddleware()])->get('/_test/dashboard', static fn (): string => 'ok');
}

it('starts a browser afresh when it signs in again', function (): void {
    browserRoutes();
    $other = User::factory()->create();

    $this->get('/_test/sign-in/' . $this->user->getKey())->assertOk();
    $this->get('/_test/lock')->assertOk();
    $this->get('/_test/dashboard')->assertStatus(423);

    // Another account in the same browser inherits nothing.
    $this->get('/_test/sign-in/' . $other->getKey())->assertOk();
    $this->get('/_test/dashboard')->assertOk();
});

it('counts a browser\'s lifetime from sign-in, not from its first request', function (): void {
    browserRoutes();
    config(['laranail.authkit.sessions.absolute_lifetime_minutes' => 60]);

    $this->get('/_test/sign-in/' . $this->user->getKey())->assertOk();
    $this->travel(61)->minutes();

    $this->get('/_test/dashboard')->assertUnauthorized()->assertJsonPath('data.reason', 'session_expired');
    $this->assertGuest('web');
});

it('prunes quiet rows, and a pruned idle token is still locked when it returns', function (): void {
    config(['laranail.authkit.sessions.idle_lock_minutes' => 15]);
    $table = (string) config('laranail.authkit.sessions.table');
    $laptop = $this->user->createToken('laptop')->plainTextToken;

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    sessionClient($this, $laptop)->postJson('api/auth/user/lock')->assertOk();
    $this->travel(2)->days();
    $tablet = $this->user->createToken('tablet')->plainTextToken;
    sessionClient($this, $tablet)->getJson('api/auth/user/tokens')->assertOk();
    expect(DB::table($table)->count())->toBe(3);

    $this->artisan('model:prune', ['--model' => [Simtabi\Laranail\AuthKit\Models\SessionState::class]])->assertSuccessful();

    expect(DB::table($table)->count())->toBe(1);
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertStatus(423);
    sessionClient($this, $laptop)->getJson('api/auth/user/tokens')->assertStatus(423);
    sessionClient($this, $tablet)->getJson('api/auth/user/tokens')->assertOk();
});

it('keeps a lock made on request when no idle lock is set', function (): void {
    $table = (string) config('laranail.authkit.sessions.table');
    $laptop = $this->user->createToken('laptop')->plainTextToken;

    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
    sessionClient($this, $laptop)->postJson('api/auth/user/lock')->assertOk();
    $this->travel(2)->days();

    $this->artisan('model:prune', ['--model' => [Simtabi\Laranail\AuthKit\Models\SessionState::class]])->assertSuccessful();

    expect(DB::table($table)->count())->toBe(1);
    sessionClient($this, $laptop)->getJson('api/auth/user/tokens')->assertStatus(423);
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertOk();
});

it('prunes a row past the absolute lifetime, locked or not', function (): void {
    config(['laranail.authkit.sessions.absolute_lifetime_minutes' => 60]);
    $table = (string) config('laranail.authkit.sessions.table');

    sessionClient($this, $this->token)->postJson('api/auth/user/lock')->assertOk();
    $this->travel(61)->minutes();

    $this->artisan('model:prune', ['--model' => [Simtabi\Laranail\AuthKit\Models\SessionState::class]])->assertSuccessful();

    expect(DB::table($table)->count())->toBe(0);
    sessionClient($this, $this->token)->getJson('api/auth/user/tokens')->assertUnauthorized();
});
