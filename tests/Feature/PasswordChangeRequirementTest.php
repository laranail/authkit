<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\AuthKit\Events\PasswordChangeRequired;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

/**
 * Forcing a password change on evidence of compromise: the publish-only column, the command, the
 * middleware, the flag lifting on a new password, and the optional breach trigger at sign-in.
 */
trait PasswordChangeEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(PasswordChangeEnvironment::class);

function passwordChangeMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/password-change/2026_12_10_000000_add_password_columns_to_users_table.php';
}

function passwordChanges(): PasswordChangeRequirementsInterface
{
    return app(PasswordChangeRequirementsInterface::class);
}

/** Routes behind the middleware, as an application would mount them, with or without a password screen. */
function passwordChangeRoutes(bool $withScreen = true, string $prefix = ''): void
{
    Route::middleware(['web', 'auth', AuthKitServiceProvider::PASSWORD_CHANGE_MIDDLEWARE])->group(function () use ($withScreen, $prefix): void {
        Route::get("{$prefix}dashboard", static fn (): string => 'dashboard')->name(ltrim("{$prefix}.dashboard", '.'));

        if ($withScreen) {
            Route::get("{$prefix}settings/password", static fn (): string => 'change it')->name(ltrim("{$prefix}.user-password.edit", '.'));
        }

        // One route per allowed name pattern, under a prefix, as a multi-guard preset names them.
        Route::post("{$prefix}account/logout", static fn (): string => 'out')->name('account.logout');
        Route::put("{$prefix}account/password", static fn (): string => 'changed')->name('account.user-password.update');
        Route::post("{$prefix}account/reset", static fn (): string => 'reset')->name('account.password.update');
        Route::post("{$prefix}account/confirm", static fn (): string => 'confirmed')->name('account.user-confirm-password.store');
    });

    Route::middleware(['web', AuthKitServiceProvider::PASSWORD_CHANGE_MIDDLEWARE])->get('open', static fn (): string => 'open')->name('open');

    // Names given after a route is added reach the lookup only on a refresh, as the framework's
    // own route loading does once it has read the routes files.
    Route::getRoutes()->refreshNameLookups();
}

beforeEach(function (): void {
    passwordChangeMigration()->up();
    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue();

    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
});

afterEach(function (): void {
    passwordChangeMigration()->down();
});

it('adds both password columns, and adds only the one an earlier release already published', function (): void {
    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue()
        ->and(Schema::hasColumn('users', 'password_set_at'))->toBeTrue();

    // An application that ran 0.2.1's migration holds the first column and not the second.
    Schema::table('users', fn ($table) => $table->dropColumn('password_set_at'));
    expect(Schema::hasColumn('users', 'password_set_at'))->toBeFalse();

    passwordChangeMigration()->up();
    expect(Schema::hasColumn('users', 'password_set_at'))->toBeTrue();

    // Run again with both present: nothing to add, nothing thrown.
    passwordChangeMigration()->up();
    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue();

    passwordChangeMigration()->down();
    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeFalse()
        ->and(Schema::hasColumn('users', 'password_set_at'))->toBeFalse();
});

it('flags an account from the command, announces it once and keeps the first time', function (): void {
    Event::fake([PasswordChangeRequired::class]);

    $this->artisan('laranail::authkit.require-password-change', ['user' => $this->user->email, 'reason' => 'found in a paste'])
        ->expectsOutputToContain('must change its password')
        ->assertExitCode(0);

    $first = $this->user->fresh()->password_change_required_at;
    expect($first)->not->toBeNull()
        ->and(passwordChanges()->isRequired($this->user->fresh()))->toBeTrue();
    Event::assertDispatched(PasswordChangeRequired::class, fn (PasswordChangeRequired $event): bool => $event->userType === User::class
        && $event->userId === (string) $this->user->getKey()
        && $event->reason === 'found in a paste');

    $this->travel(5)->minutes();

    // By numeric id this time; an account already flagged is left as it is.
    $this->artisan('laranail::authkit.require-password-change', ['user' => (string) $this->user->getKey(), 'reason' => 'again'])
        ->expectsOutputToContain('already')
        ->assertExitCode(0);

    expect($this->user->fresh()->password_change_required_at)->toEqual($first);
    Event::assertDispatchedTimes(PasswordChangeRequired::class, 1);
});

it('refuses an account it cannot find, and a blank reason', function (): void {
    $this->artisan('laranail::authkit.require-password-change', ['user' => 'nobody@example.com', 'reason' => 'leak'])
        ->expectsOutputToContain('No account matches')
        ->assertExitCode(1);

    $this->artisan('laranail::authkit.require-password-change', ['user' => $this->user->email, 'reason' => ' '])
        ->assertExitCode(1);

    expect($this->user->fresh()->password_change_required_at)->toBeNull();
});

it('names the migration to publish when the column is missing', function (): void {
    passwordChangeMigration()->down();

    $this->artisan('laranail::authkit.require-password-change', ['user' => $this->user->email, 'reason' => 'leak'])
        ->expectsOutputToContain('laranail::authkit-password-change-migrations')
        ->assertExitCode(1);
});

it('lets an account that is not flagged, and a guest, through', function (): void {
    passwordChangeRoutes();

    $this->actingAs($this->user)->get('dashboard')->assertOk();
    auth()->logout();
    $this->get('open')->assertOk();
});

it('refuses a flagged account a JSON 403 that names the reason', function (): void {
    passwordChangeRoutes();
    passwordChanges()->flag($this->user, 'leak');

    $this->actingAs($this->user)->getJson('dashboard')
        ->assertForbidden()
        ->assertJsonPath('status', 'failed')
        ->assertJsonPath('data.reason', 'password_change_required')
        ->assertJsonPath('data.message', __('laranail/authkit::messages.password_change_required'));
});

it('redirects a flagged browser to the password screen, or answers 403 without one', function (bool $withScreen): void {
    passwordChangeRoutes(withScreen: $withScreen);
    passwordChanges()->flag($this->user, 'leak');

    $response = $this->actingAs($this->user)->get('dashboard');

    $withScreen ? $response->assertRedirect(route('user-password.edit')) : $response->assertForbidden();
})->with(['with a screen' => [true], 'without one' => [false]]);

it('picks the password screen under the current route\'s own prefix', function (): void {
    passwordChangeRoutes(prefix: 'admin');
    passwordChangeRoutes();
    passwordChanges()->flag($this->user, 'leak');

    $this->actingAs($this->user)->get('admindashboard')->assertRedirect(route('admin.user-password.edit'));
});

it('still lets a flagged account change its password, confirm it and sign out', function (string $method, string $uri): void {
    passwordChangeRoutes();
    passwordChanges()->flag($this->user, 'leak');

    $this->actingAs($this->user)->call($method, $uri)->assertOk();
})->with([
    'logout'           => ['POST', 'account/logout'],
    'password update'  => ['PUT', 'account/password'],
    'password reset'   => ['POST', 'account/reset'],
    'confirm password' => ['POST', 'account/confirm'],
]);

it('lifts the flag when the password is updated or reset', function (string $how): void {
    passwordChangeRoutes();
    passwordChanges()->flag($this->user, 'leak');
    $this->actingAs($this->user);

    $input = ['password' => TestCredentials::password('replacement'), 'password_confirmation' => TestCredentials::password('replacement')];

    $how === 'reset'
        ? app(ResetUserPassword::class)->reset($this->user, $input)
        : app(UpdateUserPassword::class)->update($this->user, [...$input, 'current_password' => TestCredentials::password()]);

    expect($this->user->fresh()->password_change_required_at)->toBeNull();
    $this->get('dashboard')->assertOk();
})->with(['reset', 'update']);

it('treats every account as unflagged while the column is missing', function (): void {
    passwordChangeMigration()->down();
    passwordChangeRoutes();
    $user = $this->user->fresh();

    Model::preventAccessingMissingAttributes();

    try {
        expect(passwordChanges()->isRequired($user))->toBeFalse()
            ->and(passwordChanges()->isRequired(new GenericUser(['id' => 1])))->toBeFalse();

        passwordChanges()->clear($user);

        $this->actingAs($user)->get('dashboard')->assertOk();
    } finally {
        Model::preventAccessingMissingAttributes(false);
    }

    expect(fn () => passwordChanges()->flag($user, 'leak'))->toThrow(RuntimeException::class, 'laranail::authkit-password-change-migrations');
});

/** Have I Been Pwned's range answer saying the account's password has been seen 42 times. */
function breachedRangeBody(): string
{
    $hash = strtoupper(sha1(TestCredentials::password()));

    return substr($hash, 5) . ":42\r\n" . str_repeat('0', 35) . ':0';
}

it('flags a breached password at sign-in only when asked to', function (array $config, int $status, bool $flagged): void {
    foreach ($config as $key => $value) {
        config()->set("laranail.authkit.passwords.{$key}", $value);
    }
    $this->pwnedRangeBody = breachedRangeBody();
    $this->pwnedRangeStatus = $status;
    Event::fake([PasswordChangeRequired::class]);

    // The sign-in itself succeeds either way: the flag holds the account to the password screen.
    $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => TestCredentials::password()])->assertOk();

    expect(passwordChanges()->isRequired($this->user->fresh()))->toBe($flagged);
    $flagged
        ? Event::assertDispatched(PasswordChangeRequired::class, fn (PasswordChangeRequired $event): bool => $event->reason === 'breached')
        : Event::assertNotDispatched(PasswordChangeRequired::class);
})->with([
    'off by default'          => [[], 200, false],
    'on'                      => [['require_change_when_breached' => true], 200, true],
    'on, breach check off'    => [['require_change_when_breached' => true, 'check_breached' => false], 200, false],
    'on, the service is down' => [['require_change_when_breached' => true], 503, false],
]);

it('flags a breached password at Fortify\'s own sign-in too', function (): void {
    config()->set('laranail.authkit.passwords.require_change_when_breached', true);
    $this->pwnedRangeBody = breachedRangeBody();

    $this->post('/login', ['email' => $this->user->email, 'password' => TestCredentials::password()]);

    $this->assertAuthenticatedAs($this->user);
    expect(passwordChanges()->isRequired($this->user->fresh()))->toBeTrue();
});

it('flags nothing for a password that is not breached', function (): void {
    config()->set('laranail.authkit.passwords.require_change_when_breached', true);

    $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => TestCredentials::password()])->assertOk();

    expect(passwordChanges()->isRequired($this->user->fresh()))->toBeFalse();
});
