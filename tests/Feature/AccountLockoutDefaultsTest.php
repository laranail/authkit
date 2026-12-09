<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Simtabi\Laranail\AuthKit\Events\AccountLocked;
use Simtabi\Laranail\AuthKit\Services\AccountLockout;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/*
 * Nothing here configures the lockout: these cases run against the shipped defaults, which is what
 * an application that upgrades without touching its environment gets.
 *
 * Where a case renames the table, it creates its user first. The lockout migration reads the
 * configured table name, and the suite migrates lazily on first database use, so renaming before
 * that point creates the "missing" table under the new name and the case passes for the wrong reason.
 */

it('ships on, at NIST SP 800-63B-4 ceiling of 100 consecutive failures', function (): void {
    expect(config('laranail.authkit.lockout.enabled'))->toBeTrue()
        ->and(config('laranail.authkit.lockout.max_attempts'))->toBe(100)
        ->and(config('laranail.authkit.lockout.duration_minutes'))->toBe(15);
});

it('leaves the account open after 99 failures and locks it on the 100th', function (): void {
    Event::fake([AccountLocked::class]);
    $user = User::factory()->create();
    $lockout = app(AccountLockout::class);

    foreach (range(1, 99) as $attempt) {
        expect($lockout->recordFailure($user, 'web'))->toBe(0);
    }

    expect($lockout->retryAfter($user, 'web'))->toBe(0);
    Event::assertNotDispatched(AccountLocked::class);

    expect($lockout->recordFailure($user, 'web'))->toBe(900)
        ->and($lockout->retryAfter($user, 'web'))->toBe(900);
    Event::assertDispatchedTimes(AccountLocked::class, 1);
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
    $user = User::factory()->create();
    Schema::create('authkit_malformed_lockouts', function (Blueprint $table): void {
        $table->id();
    });
    config(['laranail.authkit.lockout.table' => 'authkit_malformed_lockouts']);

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
