<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Workbench\App\Models\VerifyingUser;
use Laravel\Fortify\FortifyServiceProvider;
use Laravel\Sanctum\SanctumServiceProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Contracts\DeleteUserInterface;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\PasswordHistory\Models\PasswordHistory;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordHistoryStore;
use Simtabi\Laranail\PasswordHistory\Providers\PasswordHistoryServiceProvider;

/**
 * `passwords.history`: refuse a password the account has used before, through laranail/password-history.
 *
 * Off by default, so the first case is that nothing changes until it is switched on.
 */
trait PasswordHistoryEnvironment
{
    protected function getPackageProviders($app): array
    {
        return [
            FortifyServiceProvider::class,
            SanctumServiceProvider::class,
            AuthKitServiceProvider::class,
            PasswordHistoryServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.password-history.keep', 5);
        $app['config']->set('session.driver', 'database');
    }
}

uses(PasswordHistoryEnvironment::class);

function historyOn(bool $on = true): void
{
    config()->set('laranail.authkit.passwords.history', $on);
}

/** @return array<string, string> */
function historyChange(string $current, string $next): array
{
    return ['current_password' => $current, 'password' => $next, 'password_confirmation' => $next];
}

function historyReset(Authenticatable $user, string $next): void
{
    app(ResetUserPassword::class)->reset($user, ['password' => $next, 'password_confirmation' => $next]);
}

function historyRows(): int
{
    return PasswordHistory::query()->count();
}

beforeEach(function (): void {
    $purposes = ['first', 'second', 'third', 'fourth'];
    expect(array_unique(array_map(TestCredentials::password(...), $purposes)))->toHaveCount(count($purposes));

    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password('first'))]);
    $this->token = $this->user->createToken('phone')->plainTextToken;
});

it('remembers nothing and refuses nothing while switched off', function (): void {
    $this->withToken($this->token)
        ->putJson('api/auth/user/password', historyChange(TestCredentials::password('first'), TestCredentials::password('second')))
        ->assertOk();

    $this->user->refresh();
    historyReset($this->user, TestCredentials::password('first'));

    expect(historyRows())->toBe(0)
        ->and(Hash::check(TestCredentials::password('first'), $this->user->fresh()->password))->toBeTrue();
});

it('remembers the replaced password and refuses it on the next change', function (): void {
    historyOn();

    $this->withToken($this->token)
        ->putJson('api/auth/user/password', historyChange(TestCredentials::password('first'), TestCredentials::password('second')))
        ->assertOk();

    expect(historyRows())->toBe(1);

    $token = $this->user->fresh()->createToken('phone')->plainTextToken;

    $this->withToken($token)
        ->putJson('api/auth/user/password', historyChange(TestCredentials::password('second'), TestCredentials::password('first')))
        ->assertUnprocessable()
        ->assertJsonValidationErrors('password');

    expect(Hash::check(TestCredentials::password('second'), $this->user->fresh()->password))->toBeTrue();
});

it('refuses the current password as a new one', function (): void {
    historyOn();

    $this->withToken($this->token)
        ->putJson('api/auth/user/password', historyChange(TestCredentials::password('first'), TestCredentials::password('first')))
        ->assertUnprocessable()
        ->assertJsonValidationErrors('password');

    expect(historyRows())->toBe(0);
});

it('refuses a remembered password at a reset, and remembers the one the reset replaces', function (): void {
    historyOn();

    historyReset($this->user, TestCredentials::password('second'));

    expect(historyRows())->toBe(1)
        ->and(fn () => historyReset($this->user->fresh(), TestCredentials::password('first')))
        ->toThrow(fn (ValidationException $e) => expect($e->errors())->toHaveKey('password'));

    expect(Hash::check(TestCredentials::password('second'), $this->user->fresh()->password))->toBeTrue();
});

it('lets a password through again once it falls out of the remembered window', function (): void {
    historyOn();
    config()->set('laranail.password-history.keep', 1);

    historyReset($this->user, TestCredentials::password('second'));
    historyReset($this->user->fresh(), TestCredentials::password('third'));
    historyReset($this->user->fresh(), TestCredentials::password('first'));

    expect(Hash::check(TestCredentials::password('first'), $this->user->fresh()->password))->toBeTrue();
});

it('refuses a remembered password typed in another Unicode form', function (): void {
    historyOn();

    // Stored before normalisation was on: the hash is of the decomposed bytes.
    $decomposed = sprintf("%se\u{0301}", TestCredentials::password('third'));
    $composed = sprintf("%s\u{00E9}", TestCredentials::password('third'));
    expect(Normalizer::normalize($decomposed, Normalizer::FORM_KC))->toBe($composed);

    historyReset($this->user, $decomposed);
    historyReset($this->user->fresh(), TestCredentials::password('second'));

    config()->set('laranail.authkit.passwords.normalize_unicode', true);

    // The decomposed spelling normalises to a form the stored hash never saw, so only checking
    // the bytes as typed finds it.
    expect(fn () => historyReset($this->user->fresh(), $decomposed))
        ->toThrow(fn (ValidationException $e) => expect($e->errors())->toHaveKey('password'));

    // And a password remembered in normal form is found whichever spelling is typed.
    historyReset($this->user->fresh(), $composed . 'x');
    historyReset($this->user->fresh(), TestCredentials::password('fourth'));

    expect(fn () => historyReset($this->user->fresh(), sprintf("%se\u{0301}x", TestCredentials::password('third'))))
        ->toThrow(fn (ValidationException $e) => expect($e->errors())->toHaveKey('password'));
});

it('remembers no password the holder never chose', function (): void {
    historyOn();
    $migration = require dirname(__DIR__, 2) . '/database/migrations/password-change/2026_12_10_000000_add_password_columns_to_users_table.php';
    $migration->up();

    // A provider-created account: a random password, and password_set_at empty.
    $user = User::factory()->create(['password' => Hash::make(bin2hex(random_bytes(16))), 'password_set_at' => null]);

    historyReset($user, TestCredentials::password('second'));
    historyReset($user->fresh(), TestCredentials::password('third'));

    // Only the chosen 'second' is remembered, not the random one before it.
    expect(historyRows())->toBe(1);
});

it('refuses the change when the history cannot be read', function (): void {
    historyOn();
    app()->instance(PasswordHistoryStore::class, new class implements PasswordHistoryStore
    {
        public function recent(Authenticatable $user, int $keep): iterable
        {
            throw new RuntimeException('history store down');
        }

        public function record(Authenticatable $user, string $hash): void {}

        public function prune(Authenticatable $user, int $keep): int
        {
            return 0;
        }

        public function forget(Authenticatable $user): int
        {
            return 0;
        }
    });

    expect(fn () => historyReset($this->user, TestCredentials::password('second')))
        ->toThrow(fn (ValidationException $e) => expect($e->errors())->toHaveKey('password'));

    expect(Hash::check(TestCredentials::password('first'), $this->user->fresh()->password))->toBeTrue();
});

it('keeps the old password when the history cannot be written', function (): void {
    historyOn();
    app()->instance(PasswordHistoryStore::class, new class implements PasswordHistoryStore
    {
        public function recent(Authenticatable $user, int $keep): iterable
        {
            return [];
        }

        public function record(Authenticatable $user, string $hash): void
        {
            throw new RuntimeException('history store down');
        }

        public function prune(Authenticatable $user, int $keep): int
        {
            return 0;
        }

        public function forget(Authenticatable $user): int
        {
            return 0;
        }
    });

    expect(fn () => historyReset($this->user, TestCredentials::password('second')))
        ->toThrow(RuntimeException::class, 'history store down');

    expect(Hash::check(TestCredentials::password('first'), $this->user->fresh()->password))->toBeTrue();
});

it('keeps the old password when a change cannot be remembered', function (): void {
    historyOn();
    app()->instance(PasswordHistoryStore::class, new class implements PasswordHistoryStore
    {
        public function recent(Authenticatable $user, int $keep): iterable
        {
            return [];
        }

        public function record(Authenticatable $user, string $hash): void
        {
            throw new RuntimeException('history store down');
        }

        public function prune(Authenticatable $user, int $keep): int
        {
            return 0;
        }

        public function forget(Authenticatable $user): int
        {
            return 0;
        }
    });

    $this->withoutExceptionHandling();

    expect(fn () => $this->withToken($this->token)
        ->putJson('api/auth/user/password', historyChange(TestCredentials::password('first'), TestCredentials::password('second'))))
        ->toThrow(RuntimeException::class, 'history store down');

    expect(Hash::check(TestCredentials::password('first'), $this->user->fresh()->password))->toBeTrue();
});

it('says so when history is switched on without laranail/password-history', function (): void {
    historyOn();
    app()->offsetUnset(PasswordHistoryStore::class);

    expect(fn () => historyReset($this->user, TestCredentials::password('second')))
        ->toThrow(RuntimeException::class, 'laranail/password-history');
});

it('forgets the registrant\'s history when the address\'s owner claims the account', function (): void {
    historyOn();

    $squatter = VerifyingUser::query()->create([
        'name'     => 'Kofi Boateng',
        'email'    => 'kofi@example.com',
        'password' => TestCredentials::password('first'),
    ]);
    app(PasswordHistoryStore::class)->record($squatter, Hash::make(TestCredentials::password('second')));

    // The owner happens to choose what the registrant once used: that history is not the owner's.
    historyReset($squatter, TestCredentials::password('second'));

    $remembered = PasswordHistory::query()->pluck('hash');

    expect(Hash::check(TestCredentials::password('second'), $squatter->fresh()->password))->toBeTrue()
        ->and($remembered->contains(fn (string $hash): bool => Hash::check(TestCredentials::password('second'), $hash)))->toBeFalse()
        ->and($remembered->contains(fn (string $hash): bool => Hash::check(TestCredentials::password('first'), $hash)))->toBeFalse();
});

it('forgets the history with the account', function (): void {
    historyOn();
    historyReset($this->user, TestCredentials::password('second'));
    expect(historyRows())->toBe(1);

    app(DeleteUserInterface::class)->execute($this->user->fresh(), TestCredentials::password('second'));

    expect(historyRows())->toBe(0);
});

it('forgets the history even after the switch is turned off', function (): void {
    historyOn();
    historyReset($this->user, TestCredentials::password('second'));
    historyOn(false);

    app(DeleteUserInterface::class)->execute($this->user->fresh(), TestCredentials::password('second'));

    expect(historyRows())->toBe(0);
});

it('reports when the password changed, newest first', function (): void {
    historyOn();

    $this->travelTo(now()->subDays(10));
    historyReset($this->user, TestCredentials::password('second'));
    $this->travelBack();
    historyReset($this->user->fresh(), TestCredentials::password('third'));

    $token = $this->user->fresh()->createToken('phone')->plainTextToken;

    $response = $this->withToken($token)->getJson('api/auth/user/password')
        ->assertOk()
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertJsonPath('data.password.change_required', false)
        ->assertJsonCount(2, 'data.password.changes');

    $changes = $response->json('data.password.changes');

    expect(strtotime($changes[0]))->toBeGreaterThan(strtotime($changes[1]))
        ->and(json_encode($response->json()))->not->toContain('$2y$');
});

it('reports no change times while history is off', function (): void {
    $this->withToken($this->token)->getJson('api/auth/user/password')
        ->assertOk()
        ->assertJsonPath('data.password.changes', null);
});

it('reports nothing to a guest', function (): void {
    $this->getJson('api/auth/user/password')->assertUnauthorized();
});
