<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * `two_factor.required`: every account must hold a second factor (NIST AAL2).
 *
 * A password-only token can still reach enrolment and logout, so an account can comply, and cannot
 * change the account. The refusal carries a machine-readable status, because a client cannot branch
 * on a translated message.
 */
trait TwoFactorRequiredEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.required', true);
    }
}

uses(TwoFactorRequiredEnvironment::class);

beforeEach(function (): void {
    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => Hash::make($this->password)]);
});

function requiredPasswordChange(): array
{
    return [
        'current_password'      => test()->password,
        'password'              => TestCredentials::password('replacement'),
        'password_confirmation' => TestCredentials::password('replacement'),
    ];
}

function confirmTotpFactor(User $user): void
{
    $user->forceFill([
        'two_factor_secret'       => encrypt(str_repeat('A', 32)),
        'two_factor_method'       => 'totp',
        'two_factor_confirmed_at' => now(),
    ])->save();
}

it('refuses an account change from an account with no factor, saying why', function (): void {
    $token = $this->user->createToken('password-only')->plainTextToken;

    $this->withToken($token)->putJson('api/auth/user/password', requiredPasswordChange())
        ->assertForbidden()
        ->assertJsonPath('status', 'two_factor_enrolment_required');
});

it('still lets an account with no factor enrol and sign out', function (): void {
    $token = $this->user->createToken('password-only')->plainTextToken;

    $this->withToken($token)->getJson('api/auth/user/two-factor')->assertOk();
    $this->withToken($token)->postJson('api/auth/logout')->assertSuccessful();
});

it('refuses an account change from a token that never answered the factor', function (): void {
    confirmTotpFactor($this->user);
    $token = $this->user->createToken('password-only')->plainTextToken;

    $this->withToken($token)->putJson('api/auth/user/password', requiredPasswordChange())
        ->assertForbidden()
        ->assertJsonPath('status', 'mfa_required');
});

it('lets a token that answered the factor change the account', function (): void {
    confirmTotpFactor($this->user);
    $token = $this->user->createToken('verified', ['*', 'two-factor:verified'])->plainTextToken;

    $this->withToken($token)->putJson('api/auth/user/password', requiredPasswordChange())
        ->assertOk();
});

it('guards every account-changing route, not only the password', function (string $method, string $uri): void {
    $token = $this->user->createToken('password-only')->plainTextToken;

    $this->withToken($token)->json($method, $uri, [])
        ->assertForbidden()
        ->assertJsonPath('status', 'two_factor_enrolment_required');
})->with([
    'profile'      => ['PUT', 'api/auth/user/profile-information'],
    'email change' => ['POST', 'api/auth/user/email-change'],
    'deletion'     => ['DELETE', 'api/auth/user'],
]);
