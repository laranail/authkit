<?php

declare(strict_types=1);

use Laravel\Sanctum\Sanctum;
use Workbench\App\Models\User;
use Laravel\Sanctum\PersonalAccessToken;
use Illuminate\Auth\Access\AuthorizationException;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Simtabi\Laranail\AuthKit\Contracts\LoginUserInterface;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;
use Simtabi\Laranail\AuthKit\Contracts\IssueTokenForUserInterface;

// A disabled account cannot sign in by any first factor, and what it already holds stops working
// without being revoked. The checks sit where credentials are minted, so a factor added later
// cannot route around them.

trait AccountStatusEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.accounts.disabled_attribute', 'disabled_at');
    }
}

uses(AccountStatusEnvironment::class);

function statusAccount(bool $disabled): User
{
    $user = User::query()->create([
        'name'     => 'Kwame Asante',
        'email'    => 'kwame@example.com',
        'password' => TestCredentials::password(),
    ]);

    if ($disabled) {
        $user->forceFill(['disabled_at' => now()])->save();
    }

    return $user;
}

it('lets every account sign in while no attribute is named', function (): void {
    config(['laranail.authkit.accounts.disabled_attribute' => null]);

    expect(app(AccountStatusInterface::class)->canSignIn(statusAccount(disabled: true)))->toBeTrue();
});

it('signs an enabled account in over the API', function (): void {
    statusAccount(disabled: false);

    $this->postJson('api/auth/login', ['email' => 'kwame@example.com', 'password' => TestCredentials::password()])
        ->assertOk()
        ->assertJsonStructure(['data' => ['token']]);
});

it('refuses a disabled account its token even with the right password', function (): void {
    statusAccount(disabled: true);

    $response = $this->postJson('api/auth/login', ['email' => 'kwame@example.com', 'password' => TestCredentials::password()])
        ->assertForbidden()
        ->assertJsonPath('message', __('laranail/authkit::messages.account_unavailable'));

    expect($response->getContent())->not->toContain('"token"')
        ->and(PersonalAccessToken::query()->count())->toBe(0);
});

it('refuses at the token issuer and at the browser sign-in, which every factor reaches', function (): void {
    $user = statusAccount(disabled: true);

    expect(fn () => app(IssueTokenForUserInterface::class)->execute($user, 'any'))
        ->toThrow(AuthorizationException::class);

    expect(fn () => app(LoginUserInterface::class)->execute($user, 'web'))
        ->toThrow(AuthorizationException::class);

    expect(auth('web')->check())->toBeFalse();
});

it('refuses a token issued before the account was disabled, and honours it again once enabled', function (): void {
    $user = statusAccount(disabled: false);
    $token = $user->createToken('before')->plainTextToken;

    $this->withToken($token)->getJson('api/auth/user')->assertOk();

    $user->forceFill(['disabled_at' => now()])->save();
    app('auth')->forgetGuards();

    $this->withToken($token)->getJson('api/auth/user')
        ->assertForbidden()
        ->assertJsonPath('data.reason', 'account_unavailable');

    $this->withToken($token)->getJson('api/auth/user/sessions')->assertForbidden();

    $user->forceFill(['disabled_at' => null])->save();
    app('auth')->forgetGuards();

    $this->withToken($token)->getJson('api/auth/user')->assertOk();
});

it('lets a disabled account sign out', function (): void {
    $user = statusAccount(disabled: true);
    Sanctum::actingAs($user, ['*']);

    $this->postJson('api/auth/logout')->assertSuccessful();
});

it('signs a disabled account straight back out of Fortify\'s browser sign-in', function (): void {
    FortifyRoutes::mount();
    statusAccount(disabled: true);

    $this->post('/login', ['email' => 'kwame@example.com', 'password' => TestCredentials::password()])
        ->assertSessionHasErrors(['email' => __('laranail/authkit::messages.account_unavailable')]);

    $this->assertGuest();
});

it('signs an enabled account in through Fortify\'s browser sign-in', function (): void {
    FortifyRoutes::mount();
    $user = statusAccount(disabled: false);

    $this->post('/login', ['email' => 'kwame@example.com', 'password' => TestCredentials::password()]);

    $this->assertAuthenticatedAs($user);
});
