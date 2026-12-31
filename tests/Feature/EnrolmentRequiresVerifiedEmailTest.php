<?php

declare(strict_types=1);

use Illuminate\Support\Str;
use Illuminate\Http\Request;
use Laravel\Sanctum\Sanctum;
use Illuminate\Session\Store;
use Workbench\App\Models\User;
use Workbench\App\Models\VerifyingUser;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Auth\Access\AuthorizationException;
use Simtabi\Laranail\AuthKit\Enums\IdentityLinkFailure;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Exceptions\IdentityLinkException;
use Simtabi\Laranail\AuthKit\Contracts\IdentityLinkingInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;

// A way into an account added before its address is proven came from whoever registered it, who
// need not be the address's owner. So an account that must verify cannot gain one until it has:
// no second factor, no passkey, no linked provider.

trait EnrolmentEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('auth.providers.users.model', VerifyingUser::class);
    }
}

uses(EnrolmentEnvironment::class);

function enrolmentAccount(bool $verified): VerifyingUser
{
    $user = VerifyingUser::query()->create([
        'name'     => 'Kofi Boateng',
        'email'    => 'kofi@example.com',
        'password' => TestCredentials::password(),
    ]);

    if ($verified) {
        $user->forceFill(['email_verified_at' => now()])->save();
    }

    return $user;
}

function enrolmentLinkRequest(): Request
{
    $session = new Store('authkit_enrolment_test', new ArraySessionHandler(120), Str::random(40));
    $session->start();
    $session->put('auth.password_confirmed_at', time());

    $request = Request::create(uri: '/account/connections', method: 'POST');
    $request->setLaravelSession($session);

    return $request;
}

it('refuses to begin two-factor enrolment before the address is verified', function (): void {
    Sanctum::actingAs(enrolmentAccount(verified: false), ['*']);

    $this->postJson('api/auth/user/two-factor', ['password' => TestCredentials::password(), 'method' => 'totp'])
        ->assertForbidden();
});

it('refuses two-factor enrolment in the service too, whoever calls it', function (): void {
    expect(fn () => app(TwoFactorAuthenticationInterface::class)->beginTotp(enrolmentAccount(verified: false)))
        ->toThrow(AuthorizationException::class);
});

it('refuses to start linking a provider before the address is verified', function (): void {
    expect(fn () => app(IdentityLinkingInterface::class)->issueIntent(
        request: enrolmentLinkRequest(),
        user: enrolmentAccount(verified: false),
        guard: 'web',
        provider: 'github',
    ))->toThrow(fn (IdentityLinkException $exception) => expect($exception->failure)->toBe(IdentityLinkFailure::EmailUnverified));
});

it('refuses to finish linking when the address stopped being verified after the start', function (): void {
    $user = enrolmentAccount(verified: true);
    $request = enrolmentLinkRequest();
    $token = app(IdentityLinkingInterface::class)->issueIntent($request, $user, 'web', 'github');

    // An email change between the two steps leaves the new address unproven.
    $user->forceFill(['email_verified_at' => null])->save();

    expect(fn () => app(IdentityLinkingInterface::class)->consumeIntent($request, $token, $user, 'web', 'github'))
        ->toThrow(fn (IdentityLinkException $exception) => expect($exception->failure)->toBe(IdentityLinkFailure::EmailUnverified));
});

it('refuses to store a passkey for an account whose address is not verified', function (): void {
    expect(fn () => enrolmentAccount(verified: false)->passkeys()->create([
        'name'          => 'Laptop',
        'credential_id' => 'enrolment-unverified',
        'credential'    => [],
    ]))->toThrow(AuthorizationException::class);
});

it('refuses passkey registration options before the address is verified', function (): void {
    Sanctum::actingAs(enrolmentAccount(verified: false), ['*']);

    $this->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    $this->postJson('api/auth/user/passkeys/options')->assertForbidden();
});

it('lets a verified account enrol all three', function (): void {
    $user = enrolmentAccount(verified: true);

    expect(app(TwoFactorAuthenticationInterface::class)->beginTotp($user))->toHaveKey('secret')
        ->and(app(IdentityLinkingInterface::class)->issueIntent(enrolmentLinkRequest(), $user, 'web', 'github'))->toBeString()
        ->and($user->passkeys()->create(['name' => 'Laptop', 'credential_id' => 'enrolment-verified', 'credential' => []])->exists)->toBeTrue();
});

it('does not gate an application that does not verify addresses', function (): void {
    $user = User::factory()->create(['email_verified_at' => null]);

    expect(app(TwoFactorAuthenticationInterface::class)->beginTotp($user))->toHaveKey('secret')
        ->and($user->passkeys()->create(['name' => 'Laptop', 'credential_id' => 'enrolment-plain', 'credential' => []])->exists)->toBeTrue();
});
