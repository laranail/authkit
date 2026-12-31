<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\RateLimiter;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Actions\LogoutUser;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;

/*
 * One browser, two guards, one Laravel session: whatever one guard proves, unlocks or ends must
 * stay its own.
 */

trait TwoGuards
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => User::class]);
        $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);
    }
}

uses(TwoGuards::class);

beforeEach(function (): void {
    $this->web = User::factory()->create(['password' => Hash::make(TestCredentials::password('web'))]);
    $this->admin = User::factory()->create(['password' => Hash::make(TestCredentials::password('admin'))]);

    Route::get('/login', static fn (): string => 'login')->name('login');
    Route::get('/confirm-password', static fn (): string => 'confirm')->name('password.confirm');

    Route::middleware('web')->group(function (): void {
        foreach (['web', 'admin'] as $guard) {
            $owner = fn () => $guard === 'web' ? $this->web : $this->admin;

            Route::get("/_{$guard}/signin", function () use ($guard, $owner): string {
                Auth::guard($guard)->login($owner(), request()->boolean('remember'));

                return 'in';
            });
            Route::get("/_{$guard}/page", static fn (): string => 'ok')->middleware(["auth:{$guard}", AuthKit::unlockedMiddleware()]);
            Route::get("/_{$guard}/lock", static function (): string {
                app(SessionStatesInterface::class)->lock(request());

                return 'locked';
            })->middleware("auth:{$guard}");
            Route::get("/_{$guard}/secret", static fn (): string => 'ok')->middleware(["auth:{$guard}", 'password.confirm']);
            Route::get("/_{$guard}/confirm", static function (): string {
                request()->session()->passwordConfirmed();

                return 'confirmed';
            })->middleware("auth:{$guard}");
            Route::get("/_{$guard}/mfa", static fn (): string => 'ok')->middleware(["auth:{$guard}", 'laranail-authkit-two-factor']);
            Route::get("/_{$guard}/passed", static function () use ($owner, $guard): string {
                AuthKit::markTwoFactorVerified(request()->session(), $guard, $owner());

                return 'passed';
            })->middleware("auth:{$guard}");
            Route::get("/_{$guard}/signout", static function () use ($guard): string {
                app(LogoutUser::class)->execute($guard);

                return 'out';
            });
        }

        Route::get('/_plain', static fn (): string => Auth::guard('web')->check() ? 'web' : 'guest');
    });
    app('router')->getRoutes()->refreshNameLookups();
});

it('keeps a locked guard locked when another guard signs in', function (): void {
    $this->get('/_admin/signin')->assertOk();
    $this->get('/_admin/lock')->assertOk();

    $this->get('/_web/signin')->assertOk();

    $this->get('/_web/page')->assertOk();
    $this->get('/_admin/page')->assertStatus(423);
});

it('does not count one guard second factor for another', function (): void {
    $this->mock(TwoFactorAuthenticationInterface::class)->shouldReceive('enabled')->andReturnTrue();
    $this->get('/_web/signin');
    $this->get('/_admin/signin');

    $this->get('/_web/passed');

    $this->get('/_web/mfa')->assertOk();
    $this->get('/_admin/mfa')->assertForbidden();
});

it('does not carry a password confirmation to another guard', function (): void {
    $this->get('/_web/signin');
    $this->get('/_admin/signin');

    $this->get('/_web/confirm');

    $this->get('/_web/secret')->assertOk();
    $this->get('/_admin/secret')->assertRedirect();
});

it('signs out one guard and leaves the other signed in', function (): void {
    $this->get('/_web/signin');
    $this->get('/_admin/signin');
    $this->withSession(['cart' => 'kept']);

    $this->get('/_admin/signout')->assertOk();

    $this->assertGuest('admin');
    $this->assertAuthenticatedAs($this->web, 'web');
    expect(session('cart'))->toBe('kept');
    $this->get('/_web/page')->assertOk();
});

it('still ends the whole session when the only signed in guard signs out', function (): void {
    $this->get('/_web/signin');
    $this->withSession(['cart' => 'gone']);

    $this->get('/_web/signout')->assertOk();

    expect(session('cart'))->toBeNull();
});

it('keeps one guard signed in when the other password changes', function (): void {
    $this->get('/_web/signin');
    $this->get('/_admin/signin');
    $this->get('/_plain');

    $this->admin->forceFill(['password' => Hash::make(TestCredentials::password('changed'))])->save();

    $this->get('/_plain')->assertOk()->assertSee('web');
    $this->assertGuest('admin');
});

it('ends a session past its lifetime on a page without the session lock', function (): void {
    config()->set('laranail.authkit.sessions.absolute_lifetime_minutes', 60);
    $this->get('/_web/signin');
    $this->get('/_plain')->assertSee('web');

    $this->travel(61)->minutes();

    $this->get('/_plain');
    $this->assertGuest('web');
});

it('starts a session resumed from the remember cookie locked', function (): void {
    config()->set('laranail.authkit.sessions.idle_lock_minutes', 60);
    $response = $this->get('/_web/signin?remember=1');
    $recaller = $response->getCookie(Auth::guard('web')->getRecallerName());

    session()->flush();
    Auth::forgetGuards();

    $this->withCookie($recaller->getName(), $recaller->getValue())->get('/_web/page')->assertStatus(423);
});

it('keeps the application password confirmation window', function (): void {
    config()->set('auth.password_timeout', 60);
    $this->get('/_web/signin');
    $this->get('/_web/confirm');
    $this->get('/_web/secret')->assertOk();

    $this->travel(61)->seconds();

    $this->get('/_web/secret')->assertRedirect();
});

it('gives two populations with the same id their own rate limits', function (): void {
    $admin = (new User)->setTable('admins');
    $admin->id = $this->web->id;
    $limit = static function (User $user): string {
        $request = Request::create('/_test', 'POST');
        $request->setUserResolver(static fn (): User => $user);

        return RateLimiter::limiter('laranail-authkit-one-time-code-send')($request)->key;
    };

    expect($limit($admin))->not->toBe($limit($this->web));
});

it('leaves an over-age page to its own route to refuse, and takes no replayed remember cookie', function (): void {
    config()->set('laranail.authkit.sessions.absolute_lifetime_minutes', 60);
    $response = $this->get('/_web/signin?remember=1');
    $recaller = $response->getCookie(Auth::guard('web')->getRecallerName());
    $this->get('/_plain')->assertSee('web');

    $this->travel(61)->minutes();
    $this->get('/_plain')->assertOk()->assertSee('guest');

    session()->flush();
    Auth::forgetGuards();
    $this->withCookie($recaller->getName(), $recaller->getValue())->get('/_plain')->assertSee('guest');
});
