<?php

declare(strict_types=1);

use Illuminate\Support\Str;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Facades\Exceptions;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Events\PolicySettingChanged;
use Simtabi\Laranail\AuthKit\Services\LaranailSettingsStore;
use Simtabi\Laranail\AuthKit\Contracts\SettingsStoreInterface;
use Simtabi\Laranail\AuthKit\Tests\Support\ArraySettingsStore;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\AuthKitSettingsInterface;

trait PolicySettingsEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(PolicySettingsEnvironment::class);

beforeEach(function (): void {
    $this->store = new ArraySettingsStore;
    app()->instance(SettingsStoreInterface::class, $this->store);
});

function policySettings(): AuthKitSettingsInterface
{
    return app(AuthKitSettingsInterface::class);
}

it('reads the config file while nothing is stored', function (): void {
    app()->forgetInstance(SettingsStoreInterface::class);

    expect(policySettings()->integer(PolicySetting::LockoutMaxAttempts))->toBe(100)
        ->and(policySettings()->integer(PolicySetting::SessionsIdleLockMinutes))->toBeNull()
        ->and(policySettings()->throttle('session_lock', 99, 99))->toBe(['max_attempts' => 6, 'decay_minutes' => 1]);
});

it('locks an account at a stored threshold', function (): void {
    $this->store->values['lockout.max_attempts'] = 3;
    $user = User::factory()->create();
    $lockout = app(AccountLockoutInterface::class);

    foreach (range(1, 2) as $attempt) {
        $lockout->recordFailure($user, 'web');
    }
    expect($lockout->retryAfter($user, 'web'))->toBe(0);

    $lockout->recordFailure($user, 'web');
    expect($lockout->retryAfter($user, 'web'))->toBeGreaterThan(0);
});

it('applies a stored throttle budget', function (): void {
    $this->store->values['throttles.session_lock.max_attempts'] = 2;
    $token = User::factory()->create()->createToken('phone')->plainTextToken;

    foreach (range(1, 2) as $attempt) {
        $this->withToken($token)->getJson('api/auth/user/lock')->assertOk();
    }
    $this->withToken($token)->getJson('api/auth/user/lock')->assertStatus(429);
});

it('locks an idle token at a stored idle time the config leaves off', function (): void {
    $this->store->values['sessions.idle_lock_minutes'] = 15;
    $token = User::factory()->create()->createToken('phone')->plainTextToken;

    $this->withToken($token)->getJson('api/auth/user/tokens')->assertOk();
    $this->travel(16)->minutes();
    app('auth')->forgetGuards();

    $this->withToken($token)->getJson('api/auth/user/tokens')->assertStatus(423);
});

it('validates a new password against a stored minimum length', function (): void {
    config(['laranail.authkit.passwords.check_breached' => false]);
    $this->store->values['passwords.min_length'] = 20;

    expect(Validator::make(['password' => Str::random(16)], ['password' => AuthKit::passwordRules()])->fails())->toBeTrue()
        ->and(Validator::make(['password' => Str::random(24)], ['password' => AuthKit::passwordRules()])->passes())->toBeTrue();
});

it('turns the breach check off from the store, and keeps it on when the config omits it', function (): void {
    config(['laranail.authkit.passwords' => ['policy' => 'nist']]);
    expect(policySettings()->boolean(PolicySetting::PasswordsCheckBreached, default: true))->toBeTrue();

    $this->store->values['passwords.check_breached'] = 'false';
    expect(policySettings()->boolean(PolicySetting::PasswordsCheckBreached, default: true))->toBeFalse();
});

it('still checks a new password against breaches when the config omits the setting', function (): void {
    Illuminate\Support\Facades\Http::fake(['api.pwnedpasswords.com/*' => Illuminate\Support\Facades\Http::response('')]);
    config(['laranail.authkit.passwords' => ['policy' => 'nist']]);

    Validator::make(['password' => Str::random(20)], ['password' => AuthKit::passwordRules()])->passes();

    Illuminate\Support\Facades\Http::assertSent(static fn ($request): bool => str_contains($request->url(), 'api.pwnedpasswords.com'));
});

it('clamps a stored value to the setting\'s bounds', function (): void {
    $this->store->values = [
        'lockout.max_attempts'                    => 500,
        'passwords.min_length'                    => 8,
        'passwords.min_length_with_second_factor' => 4,
        'passwords.max_length'                    => 32,
        'sessions.max_per_account'                => 0,
        'throttles.login.max_attempts'            => 0,
        'throttles.login.decay_minutes'           => 100_000,
    ];

    expect(policySettings()->integer(PolicySetting::LockoutMaxAttempts))->toBe(100)
        ->and(policySettings()->integer(PolicySetting::PasswordsMinLength))->toBe(15)
        ->and(policySettings()->integer(PolicySetting::PasswordsMinLengthWithSecondFactor))->toBe(8)
        ->and(policySettings()->integer(PolicySetting::PasswordsMaxLength))->toBe(64)
        ->and(policySettings()->integer(PolicySetting::SessionsMaxPerAccount))->toBe(1)
        ->and(policySettings()->throttle('login', 10, 1))->toBe(['max_attempts' => 1, 'decay_minutes' => 1_440]);
});

it('ignores and reports a stored value of the wrong type', function (): void {
    Exceptions::fake();
    $this->store->values = ['lockout.max_attempts' => 'many', 'passwords.check_breached' => 'perhaps'];

    expect(policySettings()->integer(PolicySetting::LockoutMaxAttempts))->toBe(100)
        ->and(policySettings()->boolean(PolicySetting::PasswordsCheckBreached, default: true))->toBeTrue();
    Exceptions::assertReported(fn (UnexpectedValueException $e): bool => str_contains($e->getMessage(), 'lockout.max_attempts'));
    Exceptions::assertReported(fn (UnexpectedValueException $e): bool => str_contains($e->getMessage(), 'passwords.check_breached'));
});

it('uses the config file, and reports it, when the store cannot be read', function (): void {
    Exceptions::fake();
    $this->store->values['lockout.max_attempts'] = 3;
    $this->store->failure = new RuntimeException('settings database unreachable');

    expect(policySettings()->integer(PolicySetting::LockoutMaxAttempts))->toBe(100);
    Exceptions::assertReported(fn (RuntimeException $e): bool => $e->getMessage() === 'settings database unreachable');
});

it('cannot give a budget to a throttle the config does not list', function (): void {
    $this->store->values['throttles.invented.max_attempts'] = 1;

    expect(policySettings()->throttle('invented', 10, 1))->toBe(['max_attempts' => 10, 'decay_minutes' => 1]);
});

it('reads laranail/settings under the configured prefix', function (): void {
    app()->forgetInstance(SettingsStoreInterface::class);
    config(['laranail.authkit.settings.store' => 'laranail-settings', 'laranail.authkit.settings.prefix' => 'security.auth']);
    app()->instance(LaranailSettingsStore::CONTRACT, new class
    {
        public function get(string $key, mixed $default = null): mixed
        {
            return ['security.auth.lockout.max_attempts' => 7][$key] ?? $default;
        }
    });

    expect(policySettings()->integer(PolicySetting::LockoutMaxAttempts))->toBe(7);
});

it('reports, and uses the config file, when laranail/settings is chosen but missing', function (): void {
    Exceptions::fake();
    app()->forgetInstance(SettingsStoreInterface::class);
    config(['laranail.authkit.settings.store' => 'laranail-settings']);

    expect(policySettings()->integer(PolicySetting::LockoutMaxAttempts))->toBe(100);
    Exceptions::assertReported(fn (RuntimeException $e): bool => str_contains($e->getMessage(), 'laranail/settings is not installed'));

    $this->artisan('laranail::authkit.doctor')->expectsOutputToContain('Settings store')->assertExitCode(1);
});

it('refuses a store name it does not know', function (): void {
    app()->forgetInstance(SettingsStoreInterface::class);
    config(['laranail.authkit.settings.store' => 'redis']);

    expect(fn () => policySettings())->toThrow(InvalidArgumentException::class, "'config' or 'laranail-settings'");
});

it('announces a change to a policy value in laranail/settings, and nothing else', function (): void {
    Event::fake([PolicySettingChanged::class]);
    config(['laranail.authkit.settings.store' => 'laranail-settings']);
    $saved = static fn (string $key): mixed => event('Simtabi\\Laranail\\Settings\\Events\\SettingSaved', [(object) ['store' => 'settings', 'scope' => 'global', 'key' => $key, 'locale' => '', 'version' => 2]]);

    $saved('authkit.lockout.max_attempts');
    $saved('authkit.throttles.login.decay_minutes');
    $saved('authkit.throttles.invented.max_attempts');
    $saved('authkit.two_factor.required');
    $saved('site.name');
    event('Simtabi\\Laranail\\Settings\\Events\\SettingForgotten', [(object) ['store' => 'settings', 'scope' => 'global', 'key' => 'authkit.sessions.idle_lock_minutes', 'locale' => '', 'version' => 3]]);

    Event::assertDispatchedTimes(PolicySettingChanged::class, 3);
    Event::assertDispatched(PolicySettingChanged::class, static fn (PolicySettingChanged $e): bool => $e->key === 'lockout.max_attempts' && $e->scope === 'global');
    Event::assertDispatched(PolicySettingChanged::class, static fn (PolicySettingChanged $e): bool => $e->key === 'throttles.login.decay_minutes');
    Event::assertDispatched(PolicySettingChanged::class, static fn (PolicySettingChanged $e): bool => $e->key === 'sessions.idle_lock_minutes');
});

it('announces nothing while the store is the config file', function (): void {
    Event::fake([PolicySettingChanged::class]);

    event('Simtabi\\Laranail\\Settings\\Events\\SettingSaved', [(object) ['store' => 'settings', 'scope' => 'global', 'key' => 'authkit.lockout.max_attempts']]);

    Event::assertNotDispatched(PolicySettingChanged::class);
});
