<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Simtabi\Laranail\AuthKit\Events\TokensRevoked;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

trait AccountApiEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('session.driver', 'database');
    }
}

uses(AccountApiEnvironment::class);

/** Send the next request as this token: the guard keeps the first user it resolved otherwise. */
function asToken(Simtabi\Laranail\AuthKit\Tests\TestCase $test, string $token): Simtabi\Laranail\AuthKit\Tests\TestCase
{
    app('auth')->forgetGuards();

    return $test->withToken($token);
}

beforeEach(function (): void {
    expect(TestCredentials::password('wrong'))->not->toBe(TestCredentials::password());

    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $this->token = $this->user->createToken('phone')->plainTextToken;
});

it('returns the signed-in account without its stored credentials', function (): void {
    $this->getJson('api/auth/user')->assertUnauthorized();

    $user = asToken($this, $this->token)->getJson('api/auth/user')
        ->assertOk()
        ->assertHeader('Cache-Control', 'no-store, private')
        ->json('data.user');

    expect($user)->toHaveKey('email', $this->user->email)->not->toHaveKey('password');
});

it('confirms a password for the token that sent it, and no other', function (): void {
    $laptop = $this->user->createToken('laptop')->plainTextToken;

    asToken($this, $this->token)->getJson('api/auth/user/confirm-password')
        ->assertOk()->assertJsonPath('data.confirmed', false)->assertJsonPath('data.expires_in', 0);

    asToken($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])
        ->assertOk()->assertJsonPath('data.confirmed', true)->assertJsonPath('data.expires_in', 10800);

    asToken($this, $this->token)->getJson('api/auth/user/confirm-password')->assertJsonPath('data.confirmed', true);
    asToken($this, $laptop)->getJson('api/auth/user/confirm-password')->assertJsonPath('data.confirmed', false);
});

it('lets a confirmation lapse after the configured timeout', function (): void {
    config(['laranail.authkit.password_confirmation.timeout_seconds' => 60]);

    asToken($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();

    $this->travel(61)->seconds();

    asToken($this, $this->token)->getJson('api/auth/user/confirm-password')->assertJsonPath('data.confirmed', false);
});

it('counts a wrong confirmation toward account lockout', function (): void {
    config(['laranail.authkit.lockout.max_attempts' => 2]);

    asToken($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password('wrong')])
        ->assertStatus(422)->assertJsonValidationErrors('password');
    asToken($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password('wrong')])
        ->assertStatus(429);

    // Locked until reset: the right password is refused too, and says nothing about being right.
    asToken($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])
        ->assertStatus(429);
});

it('lists the account\'s tokens and marks the one in use', function (): void {
    $this->user->createToken('laptop');
    User::factory()->create()->createToken('someone else');

    $tokens = asToken($this, $this->token)->getJson('api/auth/user/tokens')->assertOk()->json('data.tokens');

    expect($tokens)->toHaveCount(2)
        ->and(collect($tokens)->firstWhere('current', true)['name'])->toBe('phone')
        ->and(collect($tokens)->pluck('name')->sort()->values()->all())->toBe(['laptop', 'phone']);
});

it('revokes one of its own tokens and no one else\'s', function (): void {
    Event::fake([TokensRevoked::class]);
    $laptop = $this->user->createToken('laptop')->accessToken;
    $theirs = User::factory()->create()->createToken('theirs')->accessToken;

    asToken($this, $this->token)->deleteJson("api/auth/user/tokens/{$theirs->getKey()}")->assertNotFound();
    asToken($this, $this->token)->deleteJson("api/auth/user/tokens/{$laptop->getKey()}")->assertNoContent();

    expect($laptop->fresh())->toBeNull()
        ->and($theirs->fresh())->not->toBeNull();
    Event::assertDispatched(TokensRevoked::class, static fn (TokensRevoked $event): bool => $event->scope === 'one');
});

it('revokes every other token only after a fresh password confirmation', function (): void {
    Event::fake([TokensRevoked::class]);
    $this->user->createToken('laptop');
    $this->user->createToken('tablet');

    asToken($this, $this->token)->deleteJson('api/auth/user/tokens/others')
        ->assertStatus(423)->assertJsonPath('data.reason', 'password_confirmation_required');
    expect($this->user->tokens()->count())->toBe(3);

    asToken($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    asToken($this, $this->token)->deleteJson('api/auth/user/tokens/others')->assertOk()->assertJsonPath('data.revoked', 2);

    expect($this->user->tokens()->pluck('name')->all())->toBe(['phone']);
    Event::assertDispatched(TokensRevoked::class, static fn (TokensRevoked $event): bool => $event->scope === 'others');
});

it('lists browser sessions without their session ids', function (): void {
    DB::table('sessions')->insert([
        'id'         => 'laptop-session', 'user_id' => $this->user->getKey(), 'ip_address' => '10.0.0.1',
        'user_agent' => 'Laptop/1.0', 'payload' => '', 'last_activity' => now()->getTimestamp(),
    ]);

    $response = asToken($this, $this->token)->getJson('api/auth/user/sessions')->assertOk();

    expect($response->json('data.supported'))->toBeTrue()
        ->and($response->json('data.sessions'))->toHaveCount(1)
        ->and($response->json('data.sessions.0'))->toHaveKeys(['ip_address', 'user_agent', 'last_active_at', 'is_current_device'])
        ->and($response->getContent())->not->toContain('laptop-session');
});

it('signs every browser out after checking the password, and keeps the password working', function (): void {
    DB::table('sessions')->insert([
        'id'         => 'laptop-session', 'user_id' => $this->user->getKey(), 'ip_address' => '10.0.0.1',
        'user_agent' => 'Laptop/1.0', 'payload' => '', 'last_activity' => now()->getTimestamp(),
    ]);
    $hash = $this->user->fresh()->password;

    asToken($this, $this->token)->deleteJson('api/auth/user/sessions/others', ['password' => TestCredentials::password('wrong')])
        ->assertStatus(422);
    expect(DB::table('sessions')->count())->toBe(1);

    asToken($this, $this->token)->deleteJson('api/auth/user/sessions/others', ['password' => TestCredentials::password()])
        ->assertOk()->assertJsonPath('data.signed_out', 1);

    $fresh = $this->user->fresh();

    // A fresh hash of the same password: remember-me cookies carry the old hash and stop working.
    expect(DB::table('sessions')->count())->toBe(0)
        ->and($fresh->password)->not->toBe($hash)
        ->and(Hash::check(TestCredentials::password(), $fresh->password))->toBeTrue();
});

it('says so when browser sessions are not stored in the database', function (): void {
    config(['session.driver' => 'array']);

    asToken($this, $this->token)->getJson('api/auth/user/sessions')
        ->assertOk()->assertJsonPath('data.supported', false)->assertJsonPath('data.sessions', []);
});
