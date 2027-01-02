<?php

declare(strict_types=1);

use Laravel\Fortify\Fortify;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Workbench\App\Models\VerifyingUser;
use Illuminate\Support\Facades\Notification;
use Illuminate\Auth\Notifications\VerifyEmail;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * Fortify's root web routes sign in and manage an account without AuthKit's TOTP challenge or
 * durable account lockout. A core-only install must not mount them; an application that wants
 * them opts in explicitly, while the core's own REST API remains available.
 */
it('does not mount Fortify\'s root web routes on a core-only install', function (): void {
    expect(Fortify::$registersRoutes)->toBeFalse();

    foreach ([
        'login',
        'login.store',
        'logout',
        'register',
        'register.store',
        'password.request',
        'password.email',
        'password.reset',
        'password.update',
        'user-profile-information.update',
        'user-password.update',
        'password.confirm',
        'password.confirm.store',
        'password.confirmation',
        'verification.notice',
        'verification.send',
        'two-factor.login',
        'two-factor.login.store',
        'two-factor.enable',
        'two-factor.confirm',
        'two-factor.disable',
        'two-factor.qr-code',
        'two-factor.secret-key',
        'two-factor.recovery-codes',
        'two-factor.regenerate-recovery-codes',
        'passkey.login-options',
        'passkey.login',
        'passkey.confirm-options',
        'passkey.confirm',
        'passkey.registration-options',
        'passkey.store',
        'passkey.destroy',
    ] as $routeName) {
        expect(Route::has($routeName))->toBeFalse("Fortify's root route [{$routeName}] was mounted on a core-only install");
    }
});

it('refuses the bypassing root endpoints on a core-only install', function (): void {
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);

    $this->post('/login', ['email' => $user->email, 'password' => TestCredentials::password()])->assertNotFound();
    $this->post('/logout')->assertNotFound();
    $this->post('/user/confirm-password', ['password' => TestCredentials::password()])->assertNotFound();
    $this->post('/user/passkeys', [])->assertNotFound();
    $this->put('/user/profile-information', ['name' => 'Changed'])->assertNotFound();

    $this->assertGuest();
    expect($user->fresh()->passkeys()->count())->toBe(0);
});

it('keeps the REST API available on a core-only install', function (): void {
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);

    expect(Route::has('laranail-auth-api.login'))->toBeTrue()
        ->and(Route::has('laranail-auth-api.register'))->toBeTrue();

    $this->postJson('api/auth/login', [
        'email'    => $user->email,
        'password' => TestCredentials::password(),
    ])->assertOk()->assertJsonStructure(['data' => ['token']]);
});

it('serves Fortify\'s root sign-in when an application mounts those routes explicitly', function (): void {
    FortifyRoutes::mount();
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);

    expect(Route::has('login.store'))->toBeTrue();

    $this->post('/login', ['email' => $user->email, 'password' => TestCredentials::password()]);

    $this->assertAuthenticatedAs($user);
});

it('still sends a verification link that works on a core-only install', function (): void {
    Notification::fake();
    config(['auth.providers.users.model' => VerifyingUser::class]);
    $user = VerifyingUser::query()->findOrFail(User::factory()->create(['email_verified_at' => null])->getKey());

    $user->sendEmailVerificationNotification();

    $url = null;
    Notification::assertSentTo($user, VerifyEmail::class, function ($notification) use ($user, &$url): bool {
        $url = $notification->toMail($user)->actionUrl;

        return true;
    });

    $this->actingAs($user, 'web')->get($url)->assertRedirect();

    expect($user->fresh()->hasVerifiedEmail())->toBeTrue();
});
