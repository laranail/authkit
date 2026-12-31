<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Illuminate\Support\Facades\Route;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

trait MultiGuardExpiryEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
        $app['config']->set('session.driver', 'file');

        $sessions = sys_get_temp_dir() . '/authkit-multi-guard-expiry-' . getmypid();
        if (! is_dir($sessions)) {
            mkdir($sessions, 0777, true);
        }
        $app['config']->set('session.files', $sessions);
    }
}

uses(MultiGuardExpiryEnvironment::class);

beforeEach(function (): void {
    Route::middleware(['web'])->get('/login', static fn (): string => 'login')->name('login');
    Route::middleware(['web'])->get('/_test/expiry/sign-in', static function (): string {
        auth('admin')->login(User::query()->firstOrFail(), remember: true);

        return 'signed in';
    });
    Route::middleware(['web', 'auth:admin', AuthKit::unlockedMiddleware()])
        ->get('/_test/expiry/admin', static fn (): string => 'admin');

    User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
});

/** @param array<string, string> $cookies every cookie the browser holds; an absent one is sent empty */
function expiryRequest(string $uri, array $cookies): TestResponse
{
    app('auth')->forgetGuards();
    app('session')->forgetDrivers();

    foreach ($cookies as $name => $value) {
        test()->withUnencryptedCookie($name, $value);
    }

    return test()->withCredentials()->getJson($uri);
}

it('does not let an expired session on a second guard return through its remember cookie', function (): void {
    config()->set('laranail.authkit.sessions.absolute_lifetime_minutes', 60);

    $signIn = expiryRequest('/_test/expiry/sign-in', [])->assertOk();
    $recaller = auth('admin')->getRecallerName();
    $cookies = [
        $recaller                         => (string) $signIn->getCookie($recaller, decrypt: false)?->getValue(),
        (string) config('session.cookie') => (string) $signIn->getCookie((string) config('session.cookie'), decrypt: false)?->getValue(),
    ];

    expiryRequest('/_test/expiry/admin', $cookies)->assertOk();

    $this->travel(61)->minutes();
    expiryRequest('/_test/expiry/admin', $cookies)->assertUnauthorized();

    // The browser still holds the remember cookie it was given; the server must no longer take it.
    expiryRequest('/_test/expiry/admin', [...$cookies, (string) config('session.cookie') => ''])->assertUnauthorized();
});
