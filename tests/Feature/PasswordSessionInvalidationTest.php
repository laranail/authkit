<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Illuminate\Notifications\AnonymousNotifiable;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Notifications\VerifyEmailChange;

/**
 * A password reset or change is an account recovery step, so every browser already signed in to
 * the account must stop authenticating on its next request. The file session driver proves this
 * without relying on deleting rows from the sessions table: Laravel's auth.session would only
 * check the default guard, so the package's web stack checks every session guard instead.
 */
trait PasswordSessionInvalidationEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
        $app['config']->set('session.driver', 'file');

        $sessions = sys_get_temp_dir() . '/authkit-password-session-invalidation-' . getmypid();
        if (! is_dir($sessions)) {
            mkdir($sessions, 0777, true);
        }
        $app['config']->set('session.files', $sessions);
    }
}

uses(PasswordSessionInvalidationEnvironment::class);

function passwordSessionRoutes(): void
{
    Route::middleware(['web'])->get('/password-session-login', static fn (): string => 'login')->name('login');

    Route::middleware(['web'])->get('/_test/password-session/sign-in/{guard}/{id}', static function (string $guard, string $id): string {
        auth($guard)->login(User::query()->findOrFail((int) $id));

        return 'signed in';
    });

    Route::middleware(['web'])->get('/_test/password-session/public', static fn (): string => 'public');

    Route::middleware(['web', 'auth:web'])->get('/_test/password-session/private', static fn (): string => 'private');

    Route::middleware(['web', 'auth:admin'])->get('/_test/password-session/admin', static fn (): string => 'admin');

    Route::middleware(['web', 'auth:web'])->put('/_test/password-session/password', static function (Request $request): string {
        app(UpdateUserPassword::class)->update($request->user(), $request->only([
            'current_password', 'password', 'password_confirmation',
        ]));

        return 'changed';
    });
}

/** Send the next request as one browser: its cookie, a fresh guard and a fresh session store. */
function passwordSessionAs(TestCase $test, ?string $cookie): void
{
    app('auth')->forgetGuards();
    app('session')->forgetDrivers();

    $test->withUnencryptedCookie((string) config('session.cookie'), $cookie ?? '');
    $test->withCredentials();
}

function passwordSessionCookie(TestResponse $response): string
{
    $cookie = $response->getCookie((string) config('session.cookie'), decrypt: false);
    expect($cookie)->not->toBeNull();

    return (string) $cookie?->getValue();
}

function passwordSessionSignIn(TestCase $test, int $id, string $guard = 'web'): string
{
    passwordSessionAs($test, null);

    return passwordSessionCookie($test->get("/_test/password-session/sign-in/{$guard}/{$id}")->assertOk());
}

beforeEach(function (): void {
    passwordSessionRoutes();

    $this->password = TestCredentials::password();
    $this->replacement = TestCredentials::password('replacement');
    expect($this->replacement)->not->toBe($this->password);

    $this->user = User::factory()->create(['password' => Hash::make($this->password)]);
});

it('stops every browser after a password reset on a non-database session driver', function (): void {
    $laptop = passwordSessionSignIn($this, $this->user->getKey());
    $phone = passwordSessionSignIn($this, $this->user->getKey());

    passwordSessionAs($this, $laptop);
    $this->getJson('/_test/password-session/private')->assertOk();
    passwordSessionAs($this, $phone);
    $this->getJson('/_test/password-session/private')->assertOk();

    app(ResetUserPassword::class)->reset($this->user, [
        'password'              => $this->replacement,
        'password_confirmation' => $this->replacement,
    ]);

    passwordSessionAs($this, $laptop);
    $this->getJson('/_test/password-session/private')->assertUnauthorized();
    passwordSessionAs($this, $phone);
    $this->getJson('/_test/password-session/private')->assertUnauthorized();
});

it('keeps the changing browser and stops the others after a password update on a non-database session driver', function (): void {
    $laptop = passwordSessionSignIn($this, $this->user->getKey());
    $phone = passwordSessionSignIn($this, $this->user->getKey());

    passwordSessionAs($this, $phone);
    $this->getJson('/_test/password-session/private')->assertOk();

    passwordSessionAs($this, $laptop);
    $this->put('/_test/password-session/password', [
        'current_password'      => $this->password,
        'password'              => $this->replacement,
        'password_confirmation' => $this->replacement,
    ])->assertOk();

    // The same browser proved the old password and chooses the new one, so it stays signed in.
    passwordSessionAs($this, $laptop);
    $this->getJson('/_test/password-session/private')->assertOk();

    passwordSessionAs($this, $phone);
    $this->getJson('/_test/password-session/private')->assertUnauthorized();
});

it('stops a browser when a token-authenticated API request changes the password on a non-database session driver', function (): void {
    $browser = passwordSessionSignIn($this, $this->user->getKey());
    $token = $this->user->createToken('phone')->plainTextToken;

    passwordSessionAs($this, $browser);
    $this->getJson('/_test/password-session/private')->assertOk();

    passwordSessionAs($this, null);
    $this->withToken($token)->putJson('api/auth/user/password', [
        'current_password'      => $this->password,
        'password'              => $this->replacement,
        'password_confirmation' => $this->replacement,
    ])->assertOk();

    passwordSessionAs($this, $browser);
    $this->getJson('/_test/password-session/private')->assertUnauthorized();
});

it('stops a browser signed in on a second guard when the password changes', function (): void {
    $admin = passwordSessionSignIn($this, $this->user->getKey(), 'admin');

    passwordSessionAs($this, $admin);
    $this->getJson('/_test/password-session/admin')->assertOk();

    $token = $this->user->createToken('phone')->plainTextToken;
    passwordSessionAs($this, null);
    $this->withToken($token)->putJson('api/auth/user/password', [
        'current_password'      => $this->password,
        'password'              => $this->replacement,
        'password_confirmation' => $this->replacement,
    ])->assertOk();

    passwordSessionAs($this, $admin);
    $this->getJson('/_test/password-session/admin')->assertUnauthorized();
});

it('leaves guest web routes and token-authenticated API routes working', function (): void {
    passwordSessionAs($this, null);
    $this->get('/_test/password-session/public')->assertOk();

    $token = $this->user->createToken('phone')->plainTextToken;
    $this->withToken($token)->getJson('api/auth/user')->assertOk();
});

function passwordSessionChangeEmail(User $user, string $email): void
{
    Notification::fake();
    config()->set('laranail.authkit.email_change.verification_url', 'https://app.test/verify?token={token}');
    $changes = app(EmailChangeInterface::class);
    $changes->request($user, $email);
    $sent = Notification::sent(new AnonymousNotifiable, VerifyEmailChange::class)->last();
    parse_str((string) parse_url($sent->url, PHP_URL_QUERY), $query);
    $changes->confirm($user, $query['token']);
}

it('stops every other browser after an email change on a non-database session driver', function (): void {
    $browser = passwordSessionSignIn($this, $this->user->getKey());
    $neverVisited = passwordSessionSignIn($this, $this->user->getKey(), 'admin');

    passwordSessionAs($this, $browser);
    $this->getJson('/_test/password-session/private')->assertOk();

    passwordSessionAs($this, null);
    passwordSessionChangeEmail($this->user, 'moved@example.com');

    passwordSessionAs($this, $browser);
    $this->getJson('/_test/password-session/private')->assertUnauthorized();
    passwordSessionAs($this, $neverVisited);
    $this->getJson('/_test/password-session/admin')->assertUnauthorized();

    // Signing in afresh is not affected by the change.
    $fresh = passwordSessionSignIn($this, $this->user->getKey());
    passwordSessionAs($this, $fresh);
    $this->getJson('/_test/password-session/private')->assertOk();
});

it('stops the browser of a password-less account once a password is set', function (): void {
    DB::table('users')->where('id', $this->user->getKey())->update(['password' => '']);
    $registrant = passwordSessionSignIn($this, $this->user->getKey());

    passwordSessionAs($this, $registrant);
    $this->getJson('/_test/password-session/private')->assertOk();

    // The address's owner takes the account by setting a password, as a reset does.
    DB::table('users')->where('id', $this->user->getKey())->update(['password' => Hash::make($this->replacement)]);

    passwordSessionAs($this, $registrant);
    $this->getJson('/_test/password-session/private')->assertUnauthorized();
});
