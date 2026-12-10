<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

// A lost phone is signed out on its own, without signing out the laptop beside it. Each listed
// session carries an opaque handle; its id, which would let anyone holding it ride the session,
// never reaches the page.

trait SignOutChosenSessionsEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('session.driver', 'database');
    }
}

uses(SignOutChosenSessionsEnvironment::class);

function chosenSessionsClient(TestCase $test, string $token): TestCase
{
    app('auth')->forgetGuards();

    return $test->withToken($token);
}

function seedBrowser(string $id, int|string $userId, string $agent): void
{
    DB::table('sessions')->insert([
        'id' => $id, 'user_id' => $userId, 'ip_address' => '10.0.0.1', 'user_agent' => $agent, 'payload' => '', 'last_activity' => now()->getTimestamp(),
    ]);
}

/** @return array<string, string> user agent => handle */
function listedHandles(TestCase $test, string $token): array
{
    $sessions = chosenSessionsClient($test, $token)->getJson('api/auth/user/sessions')->assertOk()->json('data.sessions');

    return array_column($sessions, 'handle', 'user_agent');
}

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $this->token = $this->user->createToken('phone')->plainTextToken;

    seedBrowser('lost-phone-session', $this->user->getKey(), 'Phone/1.0');
    seedBrowser('laptop-session', $this->user->getKey(), 'Laptop/1.0');
});

it('lists a handle for each session, and never the id', function (): void {
    $response = chosenSessionsClient($this, $this->token)->getJson('api/auth/user/sessions')->assertOk();
    $handles = array_column($response->json('data.sessions'), 'handle');

    expect($handles)->toHaveCount(2)
        ->and($handles)->each->toMatch('/^[0-9a-f]{64}$/')
        ->and(array_unique($handles))->toHaveCount(2)
        ->and($response->getContent())->not->toContain('lost-phone-session')
        ->and($response->getContent())->not->toContain('laptop-session');
});

it('signs out the chosen session alone, once the password is confirmed', function (): void {
    $handles = listedHandles($this, $this->token);

    chosenSessionsClient($this, $this->token)->deleteJson('api/auth/user/sessions', ['handles' => [$handles['Phone/1.0']]])
        ->assertStatus(423)->assertJsonPath('data.reason', 'password_confirmation_required');
    expect(DB::table('sessions')->count())->toBe(2);

    chosenSessionsClient($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    chosenSessionsClient($this, $this->token)->deleteJson('api/auth/user/sessions', ['handles' => [$handles['Phone/1.0']]])
        ->assertOk()->assertJsonPath('data.signed_out', 1);

    expect(DB::table('sessions')->pluck('id')->all())->toBe(['laptop-session']);
});

it('cannot reach another account\'s session, even with its handle', function (): void {
    $other = User::factory()->create(['email' => 'kofi@example.com']);
    seedBrowser('their-session', $other->getKey(), 'Theirs/1.0');
    $theirHandle = listedHandles($this, $other->createToken('theirs')->plainTextToken)['Theirs/1.0'];

    chosenSessionsClient($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    chosenSessionsClient($this, $this->token)->deleteJson('api/auth/user/sessions', ['handles' => [$theirHandle]])
        ->assertOk()->assertJsonPath('data.signed_out', 0);

    expect(DB::table('sessions')->where('id', 'their-session')->exists())->toBeTrue();
});

it('refuses a handle that is not one', function (): void {
    chosenSessionsClient($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();

    chosenSessionsClient($this, $this->token)->deleteJson('api/auth/user/sessions', ['handles' => ['lost-phone-session']])
        ->assertUnprocessable()->assertJsonValidationErrors('handles.0');
    chosenSessionsClient($this, $this->token)->deleteJson('api/auth/user/sessions', ['handles' => []])
        ->assertUnprocessable()->assertJsonValidationErrors('handles');

    expect(DB::table('sessions')->count())->toBe(2);
});

it('stops the signed-out browser coming back through its remember-me cookie', function (): void {
    $before = TestCredentials::secret();
    $this->user->forceFill(['remember_token' => $before])->save();
    $handles = listedHandles($this, $this->token);

    chosenSessionsClient($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    chosenSessionsClient($this, $this->token)->deleteJson('api/auth/user/sessions', ['handles' => [$handles['Phone/1.0']]])->assertOk();

    expect($this->user->fresh()->getRememberToken())->not->toBe($before)->not->toBeEmpty();
});

it('leaves the remember token alone when nothing was signed out', function (): void {
    $before = TestCredentials::secret();
    $this->user->forceFill(['remember_token' => $before])->save();

    chosenSessionsClient($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    chosenSessionsClient($this, $this->token)->deleteJson('api/auth/user/sessions', ['handles' => [str_repeat('a', 64)]])
        ->assertOk()->assertJsonPath('data.signed_out', 0);

    expect($this->user->fresh()->getRememberToken())->toBe($before);
});
