<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Laravel\Sanctum\PersonalAccessToken;
use Simtabi\Laranail\AuthKit\Models\Passkey;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Tests\Support\SoftwareAuthenticator;

trait PasskeyApiEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(PasskeyApiEnvironment::class);

/** An authenticator answering from the origin the application allows, whatever `APP_URL` says. */
function softwareAuthenticator(): SoftwareAuthenticator
{
    return new SoftwareAuthenticator((string) config('passkeys.allowed_origins.0'));
}

function passkeyClient(TestCase $test, ?string $token = null): TestCase
{
    app('auth')->forgetGuards();

    return $token === null ? $test : $test->withToken($token);
}

/** Confirm the password, then register a passkey through the API, as a phone app would. */
function registerPasskey(TestCase $test, string $token, SoftwareAuthenticator $authenticator, string $name = 'Phone'): array
{
    passkeyClient($test, $token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();

    $begin = passkeyClient($test, $token)->postJson('api/auth/user/passkeys/options')->assertOk()->json('data');

    return passkeyClient($test, $token)->postJson('api/auth/user/passkeys', [
        'name'           => $name,
        'ceremony_token' => $begin['ceremony_token'],
        'credential'     => $authenticator->register($begin['options']),
    ])->assertCreated()->json('data.passkey');
}

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $this->token = $this->user->createToken('phone')->plainTextToken;
    $this->authenticator = softwareAuthenticator();
});

it('registers a passkey over a token and lists it', function (): void {
    $passkey = registerPasskey($this, $this->token, $this->authenticator);

    expect($passkey['name'])->toBe('Phone')
        ->and(Passkey::query()->count())->toBe(1);

    $listed = passkeyClient($this, $this->token)->getJson('api/auth/user/passkeys')->assertOk()->json('data.passkeys');

    expect($listed)->toHaveCount(1)
        ->and($listed[0])->toHaveKeys(['id', 'name', 'authenticator', 'last_used_at', 'created_at'])
        ->and($listed[0])->not->toHaveKey('credential');
});

it('asks for a fresh password confirmation before registering', function (): void {
    passkeyClient($this, $this->token)->postJson('api/auth/user/passkeys/options')
        ->assertStatus(423)->assertJsonPath('data.reason', 'password_confirmation_required');
});

it('signs in with a passkey and returns a token that satisfies the second factor', function (): void {
    registerPasskey($this, $this->token, $this->authenticator);

    $begin = passkeyClient($this)->postJson('api/auth/passkeys/login/options')->assertOk()->json('data');

    // Names no credential, so the options cannot reveal which accounts hold a passkey.
    expect($begin['options']['allowCredentials'] ?? [])->toBe([])
        ->and($begin['options']['userVerification'])->toBe('required')
        ->and($begin['ceremony_token'])->toHaveLength(64);

    $response = passkeyClient($this)->postJson('api/auth/passkeys/login', [
        'ceremony_token' => $begin['ceremony_token'],
        'credential'     => $this->authenticator->assert($begin['options']),
    ])->assertOk()->assertHeader('Cache-Control', 'no-store, private');

    $token = PersonalAccessToken::findToken($response->json('data.token'));

    expect($token?->tokenable_id)->toBe($this->user->getKey())
        ->and($token?->abilities)->toContain('two-factor:verified')
        ->and($response->json('data.user'))->toHaveKey('email', $this->user->email)->not->toHaveKey('password');
});

it('spends a ceremony token on its first use', function (): void {
    registerPasskey($this, $this->token, $this->authenticator);
    $begin = passkeyClient($this)->postJson('api/auth/passkeys/login/options')->json('data');
    $answer = $this->authenticator->assert($begin['options']);

    passkeyClient($this)->postJson('api/auth/passkeys/login', ['ceremony_token' => $begin['ceremony_token'], 'credential' => $answer])->assertOk();
    passkeyClient($this)->postJson('api/auth/passkeys/login', ['ceremony_token' => $begin['ceremony_token'], 'credential' => $answer])
        ->assertStatus(422)->assertJsonValidationErrors('ceremony_token');
});

it('refuses an assertion signed by another key', function (): void {
    registerPasskey($this, $this->token, $this->authenticator);
    $begin = passkeyClient($this)->postJson('api/auth/passkeys/login/options')->json('data');

    passkeyClient($this)->postJson('api/auth/passkeys/login', [
        'ceremony_token' => $begin['ceremony_token'],
        'credential'     => $this->authenticator->assert($begin['options'], SoftwareAuthenticator::strangerKey()),
    ])->assertStatus(422)->assertJsonValidationErrors('credential');

    expect(PersonalAccessToken::query()->count())->toBe(1);
});

it('refuses a passkey sign-in to a locked account', function (): void {
    registerPasskey($this, $this->token, $this->authenticator);
    $lockout = app(AccountLockoutInterface::class);

    foreach (range(1, (int) config('laranail.authkit.lockout.max_attempts')) as $attempt) {
        $lockout->recordFailure($this->user, 'web');
    }

    $begin = passkeyClient($this)->postJson('api/auth/passkeys/login/options')->json('data');

    passkeyClient($this)->postJson('api/auth/passkeys/login', [
        'ceremony_token' => $begin['ceremony_token'],
        'credential'     => $this->authenticator->assert($begin['options']),
    ])->assertStatus(429);

    expect(PersonalAccessToken::query()->count())->toBe(1);
});

it('will not let another account complete a registration it did not begin', function (): void {
    passkeyClient($this, $this->token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    $begin = passkeyClient($this, $this->token)->postJson('api/auth/user/passkeys/options')->json('data');

    $other = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $otherToken = $other->createToken('laptop')->plainTextToken;
    passkeyClient($this, $otherToken)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();

    passkeyClient($this, $otherToken)->postJson('api/auth/user/passkeys', [
        'name'           => 'Stolen',
        'ceremony_token' => $begin['ceremony_token'],
        'credential'     => $this->authenticator->register($begin['options']),
    ])->assertStatus(422)->assertJsonValidationErrors('ceremony_token');

    expect(Passkey::query()->count())->toBe(0);
});

it('renames and removes only the account\'s own passkeys', function (): void {
    $mine = registerPasskey($this, $this->token, $this->authenticator);

    $other = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $otherToken = $other->createToken('laptop')->plainTextToken;
    $theirs = registerPasskey($this, $otherToken, softwareAuthenticator(), 'Theirs');

    passkeyClient($this, $this->token)->patchJson("api/auth/user/passkeys/{$theirs['id']}", ['name' => 'Mine now'])->assertNotFound();
    passkeyClient($this, $this->token)->deleteJson("api/auth/user/passkeys/{$theirs['id']}")->assertNotFound();

    passkeyClient($this, $this->token)->patchJson("api/auth/user/passkeys/{$mine['id']}", ['name' => 'Work phone'])
        ->assertOk()->assertJsonPath('data.passkey.name', 'Work phone');
    passkeyClient($this, $this->token)->deleteJson("api/auth/user/passkeys/{$mine['id']}")->assertNoContent();

    expect(Passkey::query()->pluck('name')->all())->toBe(['Theirs']);
});

it('asks for a fresh password confirmation before removing a passkey', function (): void {
    $mine = registerPasskey($this, $this->token, $this->authenticator);

    $this->travel(config('laranail.authkit.password_confirmation.timeout_seconds') + 1)->seconds();

    passkeyClient($this, $this->token)->deleteJson("api/auth/user/passkeys/{$mine['id']}")->assertStatus(423);

    expect(Passkey::query()->count())->toBe(1);
});
