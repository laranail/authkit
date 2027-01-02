<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Laravel\Sanctum\PersonalAccessToken;
use Illuminate\Auth\Events\OtherDeviceLogout;
use Simtabi\Laranail\AuthKit\Events\SessionLoggedOut;
use Simtabi\Laranail\AuthKit\Contracts\LogoutUserInterface;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Http\Requests\UpdatePasswordRequest;
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractLogoutController;
use Simtabi\Laranail\AuthKit\Contracts\LogoutOtherBrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Api\UpdatePasswordController;

trait ActiveGuardActionsEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('session.driver', 'database');
    }
}

uses(ActiveGuardActionsEnvironment::class);

final class ActiveGuardLogoutController extends AbstractLogoutController {}

function seedGuardSession(string $id, User $user): void
{
    DB::table('sessions')->insert([
        'id'            => $id,
        'user_id'       => $user->getKey(),
        'ip_address'    => '10.0.0.1',
        'user_agent'    => 'Browser/1.0',
        'payload'       => '',
        'last_activity' => now()->getTimestamp(),
    ]);
}

beforeEach(function (): void {
    $this->adminPassword = TestCredentials::password('admin');
    $this->webPassword = TestCredentials::password('web');
    $this->replacement = TestCredentials::password('replacement');

    $this->admin = User::factory()->create(['password' => Hash::make($this->adminPassword)]);
    $this->webUser = User::factory()->create(['password' => Hash::make($this->webPassword)]);

    Route::put('/admin/user/password', [UpdatePasswordController::class, 'update'])
        ->middleware(['web', 'auth:admin'])
        ->name('admin.user-password.update');

    Route::put('/admin/password-rule', static fn (UpdatePasswordRequest $request) => response()->json(['ok' => true]))
        ->middleware(['web', 'auth:admin'])
        ->name('admin.password-rule');

    Route::post('/admin/logout', ActiveGuardLogoutController::class)
        ->middleware(['web', 'auth:admin'])
        ->name('admin.logout');

    Route::post('/admin/sessions/others', static function (Request $request, LogoutOtherBrowserSessionsInterface $logout) {
        $user = $request->user();

        return response()->json([
            'signed_out' => $logout->execute($user, $request->session()->getId()),
        ]);
    })->middleware(['web', 'auth:admin']);
});

function signInToBothMounts(object $test): void
{
    $test->actingAs($test->webUser, 'web');
    $test->actingAs($test->admin, 'admin');
}

function activeGuardPasswordPayload(string $current, string $replacement): array
{
    return [
        'current_password'      => $current,
        'password'              => $replacement,
        'password_confirmation' => $replacement,
    ];
}

it('rejects the primary web user’s password when updating an admin account', function (): void {
    signInToBothMounts($this);

    $this->putJson('/admin/user/password', activeGuardPasswordPayload($this->webPassword, $this->replacement))
        ->assertUnprocessable()
        ->assertJsonValidationErrors('current_password');

    expect(Hash::check($this->adminPassword, $this->admin->fresh()->password))->toBeTrue()
        ->and(Hash::check($this->webPassword, $this->webUser->fresh()->password))->toBeTrue();
});

it('accepts the admin user’s password and rotates the active admin guard', function (): void {
    Event::fake([OtherDeviceLogout::class]);
    seedGuardSession('admin-other-device', $this->admin);
    seedGuardSession('web-attacker-device', $this->webUser);
    signInToBothMounts($this);

    $this->putJson('/admin/user/password', activeGuardPasswordPayload($this->adminPassword, $this->replacement))
        ->assertOk();

    $fresh = $this->admin->fresh();
    expect(Hash::check($this->replacement, $fresh->password))->toBeTrue()
        ->and(Hash::check($this->adminPassword, $fresh->password))->toBeFalse()
        ->and(Hash::check($this->webPassword, $this->webUser->fresh()->password))->toBeTrue()
        ->and(DB::table('sessions')->where('id', 'admin-other-device')->exists())->toBeFalse()
        ->and(DB::table('sessions')->where('id', 'web-attacker-device')->exists())->toBeTrue();

    Event::assertDispatched(OtherDeviceLogout::class, fn (OtherDeviceLogout $event): bool => $event->guard === 'admin'
        && $event->user?->getAuthIdentifier() === $this->admin->getAuthIdentifier());
});

it('builds UpdatePasswordRequest current-password rules from the active admin guard', function (): void {
    signInToBothMounts($this);

    $this->putJson('/admin/password-rule', activeGuardPasswordPayload($this->webPassword, $this->replacement))
        ->assertUnprocessable()
        ->assertJsonValidationErrors('current_password');

    $this->putJson('/admin/password-rule', activeGuardPasswordPayload($this->adminPassword, $this->replacement))
        ->assertOk()
        ->assertJsonPath('ok', true);
});

it('logs out the active admin guard and leaves the primary web guard alone', function (): void {
    Event::fake([SessionLoggedOut::class]);
    $adminRemember = TestCredentials::secret('admin');
    $webRemember = TestCredentials::secret('web');
    $this->admin->forceFill(['remember_token' => $adminRemember])->save();
    $this->webUser->forceFill(['remember_token' => $webRemember])->save();
    signInToBothMounts($this);

    $this->postJson('/admin/logout')
        ->assertOk()
        ->assertJsonPath('status', 'passed');

    expect(auth('admin')->check())->toBeFalse()
        ->and(auth('web')->check())->toBeTrue()
        ->and($this->admin->fresh()->remember_token)->not->toBe($adminRemember)
        ->and($this->webUser->fresh()->remember_token)->toBe($webRemember);

    Event::assertDispatched(SessionLoggedOut::class, fn (SessionLoggedOut $event): bool => $event->guard === 'admin'
        && $event->userId === (string) $this->admin->getKey());
});

it('rotates other session hashes on the active admin guard and deletes that account’s rows', function (): void {
    Event::fake([OtherDeviceLogout::class]);
    seedGuardSession('admin-other-device', $this->admin);
    seedGuardSession('web-attacker-device', $this->webUser);
    signInToBothMounts($this);

    $this->postJson('/admin/sessions/others', ['password' => $this->adminPassword])
        ->assertOk()
        ->assertJsonPath('signed_out', 1);

    expect(DB::table('sessions')->where('id', 'admin-other-device')->exists())->toBeFalse()
        ->and(DB::table('sessions')->where('id', 'web-attacker-device')->exists())->toBeTrue();

    Event::assertDispatched(OtherDeviceLogout::class, fn (OtherDeviceLogout $event): bool => $event->guard === 'admin'
        && $event->user?->getAuthIdentifier() === $this->admin->getAuthIdentifier());
});

it('revokes the token through the active token guard on API logout', function (): void {
    Event::fake([SessionLoggedOut::class]);
    $token = $this->admin->createToken('phone')->plainTextToken;

    $this->withToken($token)->postJson('/api/auth/logout')
        ->assertOk()
        ->assertJsonPath('status', 'success');

    expect(PersonalAccessToken::query()->count())->toBe(0);
    Event::assertDispatched(SessionLoggedOut::class, fn (SessionLoggedOut $event): bool => $event->guard === 'sanctum'
        && $event->userId === (string) $this->admin->getKey());
});

it('ends the cookie session when a first-party client logs out through the token guard', function (): void {
    request()->setLaravelSession(app('session.store'));
    $this->actingAs($this->webUser, 'web');

    app(LogoutUserInterface::class)->execute('sanctum');

    expect(auth('web')->check())->toBeFalse();
});
