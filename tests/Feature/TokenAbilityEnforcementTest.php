<?php

declare(strict_types=1);

use Laravel\Sanctum\Sanctum;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Services\EmailChange;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * Issue #134: token abilities and OAuth scopes must gate AuthKit's protected API routes.
 *
 * The default abilities in `laranail.authkit.tokens.abilities` define three capabilities:
 * `user:read` for reads, `user:update-profile` for profile/email/2FA changes and
 * `user:update-password` for credentials and security-sensitive mutations. A narrow token must not
 * be able to escalate by calling an endpoint that asks for a different capability.
 */
trait TokenAbilityEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('session.driver', 'database');
    }
}

uses(TokenAbilityEnvironment::class);

function abilityClient(TestCase $test, string $token): TestCase
{
    app('auth')->forgetGuards();

    return $test->withToken($token);
}

function tokenWithAbilities(User $user, array $abilities): string
{
    return $user->createToken('test-token', $abilities)->plainTextToken;
}

function confirmAbilityPassword(TestCase $test, string $token, string $password): void
{
    abilityClient($test, $token)
        ->postJson('api/auth/user/confirm-password', ['password' => $password])
        ->assertOk();
}

/**
 * @return array<string, array{0: string, 1: string, 2: array<string, mixed>}>
 */
function abilityMutationCases(): array
{
    return [
        'email change request'         => ['POST', 'api/auth/user/email-change', ['email' => 'new@example.test']],
        'email change verify post'     => ['POST', 'api/auth/user/email-change/verify', ['token' => bin2hex(random_bytes(8))]],
        'email change verify get'      => ['GET', 'api/auth/user/email-change/verify', []],
        'email change cancel'          => ['DELETE', 'api/auth/user/email-change', []],
        'profile information update'   => ['PUT', 'api/auth/user/profile-information', ['name' => 'Changed']],
        'password update'              => ['PUT', 'api/auth/user/password', []],
        'password confirm'             => ['POST', 'api/auth/user/confirm-password', []],
        'password confirm code'        => ['POST', 'api/auth/user/confirm-password/code', []],
        'two-factor begin'             => ['POST', 'api/auth/user/two-factor', []],
        'two-factor confirm'           => ['POST', 'api/auth/user/two-factor/confirm', []],
        'two-factor disable'           => ['POST', 'api/auth/user/two-factor/disable', []],
        'two-factor recovery codes'    => ['POST', 'api/auth/user/two-factor/recovery-codes', []],
        'two-factor send code'         => ['POST', 'api/auth/user/two-factor/code', []],
        'account deletion'             => ['DELETE', 'api/auth/user', []],
        'session destroy'              => ['DELETE', 'api/auth/user/sessions', []],
        'session destroy others'       => ['DELETE', 'api/auth/user/sessions/others', []],
        'token revoke'                 => ['DELETE', 'api/auth/user/tokens/1', []],
        'token revoke others'          => ['DELETE', 'api/auth/user/tokens/others', []],
        'passkey registration options' => ['POST', 'api/auth/user/passkeys/options', []],
        'passkey store'                => ['POST', 'api/auth/user/passkeys', []],
        'passkey update'               => ['PATCH', 'api/auth/user/passkeys/1', []],
        'passkey destroy'              => ['DELETE', 'api/auth/user/passkeys/1', []],
        'session lock'                 => ['POST', 'api/auth/user/lock', []],
        'session unlock'               => ['POST', 'api/auth/user/unlock', []],
        'session unlock code'          => ['POST', 'api/auth/user/unlock/code', []],
        'verification notification'    => ['POST', 'api/auth/email/verification-notification', []],
        'verification code send'       => ['POST', 'api/auth/email/verification-code', []],
        'verification code verify'     => ['POST', 'api/auth/email/verify/code', []],
        'verification signed link'     => ['GET', 'api/auth/email/verify/1/hash', []],
    ];
}

beforeEach(function (): void {
    Notification::fake();

    $this->password = TestCredentials::password('ability');
    $this->user = User::factory()->create([
        'password'          => Hash::make($this->password),
        'email_verified_at' => now(),
    ]);
});

it('refuses a read-only token on every capability-changing endpoint', function (string $method, string $uri, array $payload): void {
    $token = tokenWithAbilities($this->user, ['user:read']);

    abilityClient($this, $token)
        ->json($method, $uri, $payload)
        ->assertForbidden()
        ->assertJsonPath('data.reason', 'insufficient_token_abilities');
})->with(abilityMutationCases());

it('lets a read-only token read every read-only account endpoint', function (string $uri): void {
    $token = tokenWithAbilities($this->user, ['user:read']);

    abilityClient($this, $token)->getJson($uri)->assertOk();
})->with([
    'user'            => ['api/auth/user'],
    'two-factor show' => ['api/auth/user/two-factor'],
    'confirm show'    => ['api/auth/user/confirm-password'],
    'tokens'          => ['api/auth/user/tokens'],
    'sessions'        => ['api/auth/user/sessions'],
    'passkeys'        => ['api/auth/user/passkeys'],
    'lock'            => ['api/auth/user/lock'],
    'password status' => ['api/auth/user/password'],
    'email change'    => ['api/auth/user/email-change'],
    'username'        => ['api/auth/user/username'],
]);

it('blocks the account takeover flow from the issue for a read-only token', function (): void {
    $original = $this->user->email;
    $token = tokenWithAbilities($this->user, ['user:read']);

    abilityClient($this, $token)
        ->postJson('api/auth/user/email-change', ['email' => 'attacker@example.test'])
        ->assertForbidden();

    expect($this->user->fresh()->email)->toBe($original)
        ->and(app(EmailChange::class)->pending($this->user->fresh()))->toBeNull();

    Notification::assertNothingSent();
});

it('lets a profile token change profile data and 2FA management state only', function (): void {
    $profileToken = tokenWithAbilities($this->user, ['user:update-profile']);
    confirmAbilityPassword($this, $profileToken, $this->password);

    abilityClient($this, $profileToken)
        ->postJson('api/auth/user/email-change', ['email' => 'new@example.test'])
        ->assertOk();
    abilityClient($this, $profileToken)
        ->putJson('api/auth/user/profile-information', ['name' => 'Changed', 'email' => $this->user->email])
        ->assertOk();
    abilityClient($this, $profileToken)
        ->postJson('api/auth/user/two-factor', ['password' => $this->password, 'method' => 'totp'])
        ->assertOk();
});

it('denies a profile token the read, password, credential and session capabilities', function (string $method, string $uri, array $payload): void {
    $token = tokenWithAbilities($this->user, ['user:update-profile']);

    abilityClient($this, $token)
        ->json($method, $uri, $payload)
        ->assertForbidden()
        ->assertJsonPath('data.reason', 'insufficient_token_abilities');
})->with([
    'user read'              => ['GET', 'api/auth/user', []],
    'password update'        => ['PUT', 'api/auth/user/password', []],
    'account deletion'       => ['DELETE', 'api/auth/user', []],
    'session destroy'        => ['DELETE', 'api/auth/user/sessions', []],
    'session destroy others' => ['DELETE', 'api/auth/user/sessions/others', []],
    'token revoke'           => ['DELETE', 'api/auth/user/tokens/1', []],
    'token revoke others'    => ['DELETE', 'api/auth/user/tokens/others', []],
    'passkey options'        => ['POST', 'api/auth/user/passkeys/options', []],
    'passkey store'          => ['POST', 'api/auth/user/passkeys', []],
    'passkey update'         => ['PATCH', 'api/auth/user/passkeys/1', []],
    'passkey destroy'        => ['DELETE', 'api/auth/user/passkeys/1', []],
    'session lock'           => ['POST', 'api/auth/user/lock', []],
    'session unlock'         => ['POST', 'api/auth/user/unlock', []],
]);

it('lets a password token update credentials and manage sessions and tokens only', function (): void {
    $passwordToken = tokenWithAbilities($this->user, ['user:update-password']);

    abilityClient($this, $passwordToken)
        ->postJson('api/auth/user/confirm-password', ['password' => $this->password])
        ->assertOk();

    $other = $this->user->createToken('other')->accessToken;

    abilityClient($this, $passwordToken)
        ->deleteJson("api/auth/user/tokens/{$other->getKey()}")
        ->assertNoContent();

    abilityClient($this, $passwordToken)
        ->postJson('api/auth/user/lock')
        ->assertOk();

    abilityClient($this, $passwordToken)
        ->postJson('api/auth/user/unlock', ['password' => $this->password])
        ->assertOk();
});

it('lets a password token change the password and delete the account', function (): void {
    $replacement = TestCredentials::password('replacement');
    $passwordToken = tokenWithAbilities($this->user, ['user:update-password']);

    abilityClient($this, $passwordToken)
        ->putJson('api/auth/user/password', [
            'current_password'      => $this->password,
            'password'              => $replacement,
            'password_confirmation' => $replacement,
        ])
        ->assertOk();

    $fresh = $this->user->fresh();
    $deleteToken = tokenWithAbilities($fresh, ['user:update-password']);

    abilityClient($this, $deleteToken)
        ->deleteJson('api/auth/user', ['password' => $replacement])
        ->assertNoContent();

    expect(User::find($this->user->getKey()))->toBeNull();
});

it('denies a password token profile, email, 2FA and read capabilities', function (string $method, string $uri, array $payload): void {
    $token = tokenWithAbilities($this->user, ['user:update-password']);

    abilityClient($this, $token)
        ->json($method, $uri, $payload)
        ->assertForbidden()
        ->assertJsonPath('data.reason', 'insufficient_token_abilities');
})->with([
    'user read'                 => ['GET', 'api/auth/user', []],
    'email change request'      => ['POST', 'api/auth/user/email-change', []],
    'email change verify'       => ['POST', 'api/auth/user/email-change/verify', []],
    'profile information'       => ['PUT', 'api/auth/user/profile-information', []],
    'two-factor begin'          => ['POST', 'api/auth/user/two-factor', []],
    'two-factor confirm'        => ['POST', 'api/auth/user/two-factor/confirm', []],
    'two-factor disable'        => ['POST', 'api/auth/user/two-factor/disable', []],
    'two-factor recovery'       => ['POST', 'api/auth/user/two-factor/recovery-codes', []],
    'verification notification' => ['POST', 'api/auth/email/verification-notification', []],
]);

it('allows a wildcard token to read and mutate', function (): void {
    $wildcard = tokenWithAbilities($this->user, ['*']);
    confirmAbilityPassword($this, $wildcard, $this->password);

    abilityClient($this, $wildcard)->getJson('api/auth/user')->assertOk();
    abilityClient($this, $wildcard)
        ->postJson('api/auth/user/email-change', ['email' => 'wildcard@example.test'])
        ->assertOk();
    abilityClient($this, $wildcard)
        ->putJson('api/auth/user/profile-information', ['name' => 'Wildcard', 'email' => $this->user->email])
        ->assertOk();
});

it('fails closed for a token with no abilities', function (): void {
    $empty = tokenWithAbilities($this->user, []);

    abilityClient($this, $empty)->getJson('api/auth/user')->assertForbidden();
    abilityClient($this, $empty)
        ->postJson('api/auth/user/email-change', ['email' => 'empty@example.test'])
        ->assertForbidden();
});

it('lets a token with no abilities revoke itself', function (): void {
    $empty = tokenWithAbilities($this->user, []);

    abilityClient($this, $empty)->postJson('api/auth/logout')->assertOk();

    expect($this->user->tokens()->count())->toBe(0);
});

it('allows the logout endpoint to revoke a read-only token', function (): void {
    $token = tokenWithAbilities($this->user, ['user:read']);

    abilityClient($this, $token)->postJson('api/auth/logout')->assertOk();

    expect($this->user->tokens()->count())->toBe(0);
});

it('keeps session and Sanctum::actingAs test helpers working', function (): void {
    $this->actingAs($this->user, 'sanctum')->getJson('api/auth/user')->assertOk();

    app('auth')->forgetGuards();
    Sanctum::actingAs($this->user, ['*']);
    $this->getJson('api/auth/user')->assertOk();

    app('auth')->forgetGuards();
    Sanctum::actingAs($this->user, ['user:read']);
    $this->getJson('api/auth/user')->assertOk();
    $this->putJson('api/auth/user/profile-information', ['name' => 'Nope'])->assertForbidden();

    app('auth')->forgetGuards();
    Sanctum::actingAs($this->user, ['user:update-profile']);
    // A mocked token has no key to record a confirmation against: 423 means the ability gate passed.
    $this->putJson('api/auth/user/profile-information', ['name' => 'Allowed', 'email' => $this->user->email])->assertStatus(423);
    $this->getJson('api/auth/user')->assertForbidden();
});

it('honours a generic Passport-shaped token stored as oauth_scopes', function (): void {
    $token = new class
    {
        public array $oauth_scopes = ['user:read'];
    };

    $this->actingAs($this->user->withAccessToken($token), 'sanctum');

    $this->getJson('api/auth/user')->assertOk();
    $this->putJson('api/auth/user/profile-information', ['name' => 'Nope'])->assertForbidden();
});

it('honours a generic token stored as scopes', function (): void {
    $profileToken = new class
    {
        public string $oauth_access_token_id = 'profile';

        public array $scopes = ['user:update-profile'];
    };

    $this->actingAs($this->user->withAccessToken($profileToken), 'sanctum');
    $this->postJson('api/auth/user/confirm-password', ['password' => $this->password])->assertOk();
    $this->putJson('api/auth/user/profile-information', ['name' => 'Generic', 'email' => $this->user->email])->assertOk();

    app('auth')->forgetGuards();
    $passwordToken = new class
    {
        public array $scopes = ['user:update-password'];
    };

    $this->actingAs($this->user->fresh()->withAccessToken($passwordToken), 'sanctum');
    $this->putJson('api/auth/user/password', [])->assertUnprocessable();
    $this->getJson('api/auth/user')->assertForbidden();
});

it('honours a generic token exposing can() and wildcard or empty scopes', function (): void {
    $readable = new class
    {
        private array $scopes = ['user:read'];

        public function can(string $scope): bool
        {
            return in_array('*', $this->scopes, true) || in_array($scope, $this->scopes, true);
        }
    };

    $this->actingAs($this->user->withAccessToken($readable), 'sanctum');
    $this->getJson('api/auth/user')->assertOk();

    app('auth')->forgetGuards();
    $wildcard = new class
    {
        public string $oauth_access_token_id = 'wildcard';

        private array $scopes = ['*'];

        public function can(string $scope): bool
        {
            return in_array('*', $this->scopes, true) || in_array($scope, $this->scopes, true);
        }
    };

    $this->actingAs($this->user->withAccessToken($wildcard), 'sanctum');
    $this->getJson('api/auth/user')->assertOk();
    $this->postJson('api/auth/user/confirm-password', ['password' => $this->password])->assertOk();
    $this->putJson('api/auth/user/profile-information', ['name' => 'Wild', 'email' => $this->user->email])->assertOk();

    app('auth')->forgetGuards();
    $empty = new class
    {
        private array $scopes = [];

        public function can(string $scope): bool
        {
            return false;
        }
    };

    $this->actingAs($this->user->fresh()->withAccessToken($empty), 'sanctum');
    $this->getJson('api/auth/user')->assertForbidden();
});
