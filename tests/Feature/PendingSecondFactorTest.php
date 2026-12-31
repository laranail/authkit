<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Illuminate\Support\Facades\Route;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * A browser that proved the password and owes its second factor keeps that proof in its session,
 * written by the preset, authkit-social-login or Fortify. A new password has to end it.
 */
trait PendingSecondFactorEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('session.driver', 'file');

        $sessions = sys_get_temp_dir() . '/authkit-pending-second-factor-' . getmypid();
        if (! is_dir($sessions)) {
            mkdir($sessions, 0777, true);
        }
        $app['config']->set('session.files', $sessions);
    }
}

uses(PendingSecondFactorEnvironment::class);

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);

    Route::middleware('web')->get('/_test/pending/start/{kind}', static function (Request $request, string $kind): string {
        $id = User::query()->firstOrFail()->getKey();
        $kind === 'fortify'
            ? $request->session()->put(['login.id' => $id, 'login.remember' => false])
            : $request->session()->put(AuthKit::TWO_FACTOR_PENDING, ['user_id' => $id, 'guard' => 'web', 'remember' => false]);

        return 'pending';
    });

    Route::middleware('web')->get('/_test/pending/read', static fn (Request $request): array => [
        'pending' => $request->session()->has(AuthKit::TWO_FACTOR_PENDING) || $request->session()->has('login.id'),
    ]);
});

function pendingRequest(string $uri, string $cookie = ''): TestResponse
{
    app('auth')->forgetGuards();
    app('session')->forgetDrivers();

    return test()->withUnencryptedCookie((string) config('session.cookie'), $cookie)->withCredentials()->getJson($uri);
}

it('keeps a pending second factor while the password stands, and ends it with a new one', function (string $kind): void {
    $start = pendingRequest("/_test/pending/start/{$kind}")->assertOk();
    $cookie = (string) $start->getCookie((string) config('session.cookie'), decrypt: false)?->getValue();

    pendingRequest('/_test/pending/read', $cookie)->assertJson(['pending' => true]);

    DB::table('users')->where('id', $this->user->getKey())->update(['password' => Hash::make(TestCredentials::password('next'))]);

    pendingRequest('/_test/pending/read', $cookie)->assertJson(['pending' => false]);
})->with(['authkit', 'fortify']);
