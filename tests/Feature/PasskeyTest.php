<?php

declare(strict_types=1);

use Laravel\Fortify\Features;
use Laravel\Passkeys\Passkeys;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Laravel\Fortify\Contracts\PasskeyUser;
use Simtabi\Laranail\AuthKit\Models\Passkey;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Laravel\Passkeys\Http\Controllers\PasskeyLoginController;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Laravel\Passkeys\Http\Controllers\PasskeyConfirmationController;
use Laravel\Passkeys\Http\Controllers\PasskeyRegistrationController;

it('enables Fortify passkeys and the token API without mounting Fortify\'s root routes', function (): void {
    expect(config('fortify.features'))->toContain(Features::passkeys())
        ->and(Features::enabled(Features::passkeys()))->toBeTrue();

    foreach ([
        'passkey.login-options',
        'passkey.login',
        'passkey.confirm-options',
        'passkey.confirm',
        'passkey.registration-options',
        'passkey.store',
        'passkey.destroy',
    ] as $routeName) {
        expect(Route::has($routeName))->toBeFalse("Fortify's root passkey route [{$routeName}] was mounted on a core-only install");
    }

    foreach ([
        'laranail-auth-api.passkeys-login.options',
        'laranail-auth-api.passkeys-login.store',
        'laranail-auth-api.user-passkeys.index',
        'laranail-auth-api.user-passkeys.options',
        'laranail-auth-api.user-passkeys.store',
        'laranail-auth-api.user-passkeys.update',
        'laranail-auth-api.user-passkeys.destroy',
    ] as $routeName) {
        expect(Route::has($routeName))->toBeTrue("The passkeys token API route [{$routeName}] is missing");
    }
});

it('publishes the Auth Kit passkeys migration', function (): void {
    $paths = ServiceProvider::pathsToPublish(
        provider: AuthKitServiceProvider::class,
        group: 'laranail::authkit-passkey-migrations',
    );

    expect(array_map('realpath', array_keys($paths)))
        ->toContain(realpath(dirname(__DIR__, 2) . '/database/migrations/tables'));
});

it('delegates explicitly mounted passkey routes to the laravel passkeys controllers', function (): void {
    FortifyRoutes::mount();

    expect(Route::getRoutes()->getByName('passkey.login')->getActionName())
        ->toBe(PasskeyLoginController::class . '@store')
        ->and(Route::getRoutes()->getByName('passkey.confirm')->getActionName())
        ->toBe(PasskeyConfirmationController::class . '@store')
        ->and(Route::getRoutes()->getByName('passkey.store')->getActionName())
        ->toBe(PasskeyRegistrationController::class . '@store');
});

it('applies Fortify passkey authentication and confirmation middleware when routes are explicitly mounted', function (): void {
    FortifyRoutes::mount();

    $loginRoute = Route::getRoutes()->getByName('passkey.login');
    $registrationRoute = Route::getRoutes()->getByName('passkey.registration-options');

    expect($loginRoute->middleware())->toContain('guest:web')
        ->and($registrationRoute->middleware())->toContain('auth:web')
        ->and($registrationRoute->middleware())->toContain('password.confirm');
});

it('provides the passkey user contract and polymorphic relationship', function (): void {
    $user = User::factory()->create();

    expect($user)->toBeInstanceOf(PasskeyUser::class)
        ->and(Passkeys::passkeyModel())->toBe(Passkey::class)
        ->and($user->hasPasskeysEnabled())->toBeFalse();

    $passkey = $user->passkeys()->create([
        'name'          => 'MacBook Pro',
        'credential_id' => 'credential-id',
        'credential'    => ['public-key' => 'credential'],
    ]);

    expect($user->fresh()->passkeys)->toHaveCount(1)
        ->and($user->fresh()->hasPasskeysEnabled())->toBeTrue()
        ->and($passkey->fresh()->credential)->toBe(['public-key' => 'credential'])
        ->and($passkey->passkeyable_type)->toBe(User::class)
        ->and($passkey->passkeyable_id)->toBe($user->getKey())
        ->and($passkey->passkeyable)->toBeInstanceOf(User::class)
        ->and($passkey->user_id)->toBe($user->getKey());
});
