<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Illuminate\Database\QueryException;
use Simtabi\Laranail\AuthKit\Events\AccountLocked;
use Simtabi\Laranail\AuthKit\Events\AccountUnlocked;
use Simtabi\Laranail\AuthKit\Services\AccountLockout;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/*
 * Nothing here configures the lockout: these cases run against the shipped defaults, which is what
 * an application that upgrades without touching its environment gets.
 *
 * Where a case renames the table, it creates its user first. The lockout migration reads the
 * configured table name, and the suite migrates lazily on first database use, so renaming before
 * that point creates the "missing" table under the new name and the case passes for the wrong reason.
 */

/** Fail the account's password 100 times through the service, the shipped threshold. */
function failOneHundredTimes(User $user): void
{
    $lockout = app(AccountLockout::class);

    foreach (range(1, 100) as $attempt) {
        $lockout->recordFailure($user, 'web');
    }
}

it('ships on, at NIST SP 800-63B-4 ceiling of 100 consecutive failures, until a reset', function (): void {
    expect(config('laranail.authkit.lockout.enabled'))->toBeTrue()
        ->and(config('laranail.authkit.lockout.max_attempts'))->toBe(100)
        ->and(config('laranail.authkit.lockout.duration_minutes'))->toBeNull();
});

it('reads a lock duration from the environment only when it is a number', function (?string $value, ?int $expected): void {
    $value === null ? putenv('AUTHKIT_LOCKOUT_DURATION_MINUTES') : putenv('AUTHKIT_LOCKOUT_DURATION_MINUTES=' . $value);

    try {
        $shipped = require dirname(__DIR__, 2) . '/config/laranail/authkit.php';
    } finally {
        putenv('AUTHKIT_LOCKOUT_DURATION_MINUTES');
    }

    expect($shipped['lockout']['duration_minutes'])->toBe($expected);
})->with([
    'unset'        => [null, null],
    'empty'        => ['', null],
    'not a number' => ['soon', null],
    'minutes'      => ['15', 15],
]);

it('leaves the account open after 99 failures and disables the password on the 100th', function (): void {
    Event::fake([AccountLocked::class]);
    $user = User::factory()->create();
    $lockout = app(AccountLockout::class);

    foreach (range(1, 99) as $attempt) {
        expect($lockout->recordFailure($user, 'web'))->toBe(0);
    }

    expect($lockout->retryAfter($user, 'web'))->toBe(0);
    Event::assertNotDispatched(AccountLocked::class);

    expect($lockout->recordFailure($user, 'web'))->toBe(AccountLockout::UNTIL_RESET)
        ->and($lockout->retryAfter($user, 'web'))->toBe(AccountLockout::UNTIL_RESET);
    Event::assertDispatchedTimes(AccountLocked::class, 1);
});

it('keeps that lock however long passes, refuses the right password and stops counting', function (): void {
    Event::fake([AccountUnlocked::class]);
    $user = User::factory()->create();
    failOneHundredTimes($user);
    $lockout = app(AccountLockout::class);

    $this->travel(5)->years();

    expect($lockout->retryAfter($user, 'web'))->toBe(AccountLockout::UNTIL_RESET)
        ->and($lockout->recordSuccess($user, 'web'))->toBe(AccountLockout::UNTIL_RESET)
        ->and($lockout->recordFailure($user, 'web'))->toBe(AccountLockout::UNTIL_RESET)
        ->and((int) DB::table('authkit_account_lockouts')->value('failed_attempts'))->toBe(100);
    Event::assertNotDispatched(AccountUnlocked::class);
});

it('keeps a lock on the terms it was made under when the settings change', function (): void {
    $user = User::factory()->create();
    failOneHundredTimes($user);

    config([
        'laranail.authkit.lockout.duration_minutes' => 1,
        'laranail.authkit.lockout.max_attempts'     => 1000,
    ]);
    $this->travel(1)->hours();

    expect(app(AccountLockout::class)->retryAfter($user, 'web'))->toBe(AccountLockout::UNTIL_RESET);
});

it('answers a locked JSON sign-in with no Retry-After and says to reset the password', function (): void {
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    failOneHundredTimes($user);

    $response = $this->postJson('/api/auth/login', [
        'email'    => $user->email,
        'password' => TestCredentials::password(),
    ]);

    $response->assertStatus(429)
        ->assertHeaderMissing('Retry-After')
        ->assertJsonPath('status', 'locked')
        ->assertJsonPath('data.retry_after', null)
        ->assertJsonPath('data.message', __('laranail/authkit::messages.account_locked_until_reset'));
    expect($response->json('data.token'))->toBeNull();
});

it('refuses a direct session sign-in to a locked account without a Retry-After', function (): void {
    $user = User::factory()->create();
    failOneHundredTimes($user);

    try {
        Auth::guard('web')->login($user);
        $this->fail('A session sign-in to a locked account must be refused.');
    } catch (TooManyRequestsHttpException $exception) {
        expect($exception->getHeaders())->not->toHaveKey('Retry-After')
            ->and($exception->getMessage())->toBe(__('laranail/authkit::messages.account_locked_until_reset'));
    }

    expect(Auth::guard('web')->check())->toBeFalse();
});

it('lifts the lock when the password is reset', function (): void {
    expect(TestCredentials::password('new'))->not->toBe(TestCredentials::password('old'));
    Event::fake([AccountUnlocked::class]);
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password('old'))]);
    failOneHundredTimes($user);

    app(ResetUserPassword::class)->reset($user, [
        'password'              => TestCredentials::password('new'),
        'password_confirmation' => TestCredentials::password('new'),
    ]);

    expect(app(AccountLockout::class)->retryAfter($user, 'web'))->toBe(0);
    Event::assertDispatched(AccountUnlocked::class, fn (AccountUnlocked $event): bool => $event->reason === 'password_reset');

    $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => TestCredentials::password('new')])
        ->assertOk();
});

it('lifts the lock when a signed-in holder changes the password', function (): void {
    expect(TestCredentials::password('new'))->not->toBe(TestCredentials::password('old'));
    Event::fake([AccountUnlocked::class]);
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password('old'))]);
    failOneHundredTimes($user);
    $this->actingAs($user);

    app(UpdateUserPassword::class)->update($user, [
        'current_password'      => TestCredentials::password('old'),
        'password'              => TestCredentials::password('new'),
        'password_confirmation' => TestCredentials::password('new'),
    ]);

    expect(app(AccountLockout::class)->retryAfter($user, 'web'))->toBe(0);
    Event::assertDispatched(AccountUnlocked::class, fn (AccountUnlocked $event): bool => $event->reason === 'password_changed');
});

it('names the fix when the lockout table was never migrated', function (string $operation): void {
    $user = User::factory()->create();
    config(['laranail.authkit.lockout.table' => 'authkit_never_migrated_lockouts']);
    $lockout = app(AccountLockout::class);

    try {
        $lockout->{$operation}($user, 'web');
        $this->fail('A lockout without its table must refuse, not grant.');
    } catch (RuntimeException $exception) {
        expect($exception)->not->toBeInstanceOf(QueryException::class)
            ->and($exception->getMessage())->toContain('[authkit_never_migrated_lockouts] does not exist')
            ->and($exception->getMessage())->toContain('Run php artisan migrate')
            ->and($exception->getMessage())->toContain('--tag=laranail::authkit-lockout-migrations')
            ->and($exception->getMessage())->toContain('AUTHKIT_LOCKOUT_ENABLED=false')
            ->and($exception->getPrevious())->toBeInstanceOf(QueryException::class);
    }
})->with(['retryAfter', 'recordFailure', 'recordSuccess', 'clear', 'forget']);

it('refuses a sign-in rather than skipping the lockout when its table is missing', function (): void {
    $user = User::factory()->create(['password' => bcrypt(TestCredentials::password())]);
    config(['laranail.authkit.lockout.table' => 'authkit_never_migrated_lockouts']);

    $response = $this->postJson('/api/auth/login', [
        'email'    => $user->email,
        'password' => TestCredentials::password(),
    ]);

    $response->assertStatus(500);
    expect($response->json('data.token'))->toBeNull();
});

it('rethrows any other database failure unchanged', function (): void {
    // The table exists but lacks the columns, so the query fails for a reason that is not a
    // missing table. Translating that into "run the migration" would send an operator the wrong way.
    // The framework's migrations table stands in rather than one created here: creating a table
    // commits implicitly on MySQL and MariaDB, and the lockout's own savepoint then fails first
    // (`1305 SAVEPOINT trans2 does not exist`), hiding the error this test is about.
    $user = User::factory()->create();
    config(['laranail.authkit.lockout.table' => 'migrations']);

    // A write, not a read: SQLite takes an unknown double-quoted column in a SELECT for a string
    // literal and answers without error, while an INSERT naming that column fails on every driver.
    expect(fn () => app(AccountLockout::class)->recordFailure($user, 'web'))
        ->toThrow(QueryException::class, 'account_key');
});

it('touches no table when an application turns it off', function (): void {
    $user = User::factory()->create();
    config([
        'laranail.authkit.lockout.enabled' => false,
        'laranail.authkit.lockout.table'   => 'authkit_never_migrated_lockouts',
    ]);
    $lockout = app(AccountLockout::class);

    expect($lockout->recordFailure($user, 'web'))->toBe(0)
        ->and($lockout->retryAfter($user, 'web'))->toBe(0);
});
