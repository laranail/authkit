<?php

declare(strict_types=1);

use Laravel\Fortify\Features;
use Laravel\Passkeys\Passkeys;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Laravel\Fortify\Contracts\PasskeyUser;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Simtabi\Laranail\AuthKit\Models\Passkey;
use Laravel\Passkeys\PasskeysServiceProvider;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Simtabi\Laranail\AuthKit\Actions\VerifyOwnedPasskey;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Laravel\Passkeys\Http\Controllers\PasskeyLoginController;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Laravel\Passkeys\Http\Controllers\PasskeyConfirmationController;
use Laravel\Passkeys\Http\Controllers\PasskeyRegistrationController;
use Simtabi\Laranail\AuthKit\Http\Controllers\PasskeyRegistrationController as AuthKitPasskeyRegistrationController;

class OtherPasskeyOwner extends User
{
    protected $table = 'users';
}

trait PasskeyBrowserEnvironment
{
    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), PasskeysServiceProvider::class];
    }
}

uses(PasskeyBrowserEnvironment::class);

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
        ->toBe(PasskeyRegistrationController::class . '@store')
        ->and(app(PasskeyRegistrationController::class))
        ->toBeInstanceOf(AuthKitPasskeyRegistrationController::class);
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

it('authorizes browser passkey deletion by polymorphic owner type as well as id', function (): void {
    FortifyRoutes::mount();

    $user = User::factory()->create();
    $other = OtherPasskeyOwner::query()->findOrFail($user->getKey());

    $theirs = $other->passkeys()->create([
        'name'          => 'Other model key',
        'credential_id' => 'other-owner-credential',
        'credential'    => ['public-key' => 'other'],
    ]);
    $mine = $user->passkeys()->create([
        'name'          => 'My key',
        'credential_id' => 'my-credential',
        'credential'    => ['public-key' => 'mine'],
    ]);

    expect($theirs->passkeyable_type)->toBe(OtherPasskeyOwner::class)
        ->and($theirs->passkeyable_id)->toBe($mine->passkeyable_id);

    $this->actingAs($user, 'web')
        ->withSession(['auth.password_confirmed_at' => time()])
        ->deleteJson(route('passkey.destroy', $theirs))
        ->assertForbidden();

    expect(Passkey::query()->whereKey($theirs->getKey())->exists())->toBeTrue();

    $this->actingAs($user, 'web')
        ->withSession(['auth.password_confirmed_at' => time()])
        ->deleteJson(route('passkey.destroy', $mine))
        ->assertOk()
        ->assertJsonPath('status', 'passkey-deleted');

    expect(Passkey::query()->whereKey($mine->getKey())->exists())->toBeFalse()
        ->and(Passkey::query()->whereKey($theirs->getKey())->exists())->toBeTrue();
});

it('refuses another model\'s passkey with the same id at sign-in and confirmation', function (): void {
    $user = User::factory()->create();
    $other = (new OtherPasskeyOwner)->newFromBuilder($user->getAttributes());
    $passkey = (new Passkey)->forceFill(['passkeyable_type' => $other->getMorphClass(), 'passkeyable_id' => $user->getKey()]);
    $passkey->setRelation('user', User::query()->getModel()->newFromBuilder($user->getAttributes()));
    $verify = app(VerifyPasskey::class);

    expect(fn () => $verify->ensurePasskeyBelongsToUser($passkey, $user))
        ->toThrow(InvalidPasskeyException::class);

    $passkey->setRelation('user', $user);

    expect(fn () => (new VerifyOwnedPasskey(OtherPasskeyOwner::class))->ensurePasskeyBelongsToUser($passkey, null))
        ->toThrow(InvalidPasskeyException::class)
        ->and(app(PasskeyLoginController::class))
        ->toBeInstanceOf(Simtabi\Laranail\AuthKit\Http\Controllers\PasskeyLoginController::class);
});
