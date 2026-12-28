<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Foundation\Auth\User as PlainUser;
use Simtabi\Laranail\AuthKit\Tests\Support\LocklessStore;

/** An application's user model before it has adopted anything: no Sanctum, no passkeys. */
final class DoctorBareUser extends PlainUser
{
    protected $table = 'users';
}

it('passes on an application that has everything, warning about what only does less', function (): void {
    $this->artisan('laranail::authkit.doctor')
        ->expectsOutputToContain('Every enabled feature has what it needs.')
        // The suite runs on array session, mail and cache drivers, so all three warn.
        ->expectsOutputToContain('lists no browser sessions')
        ->assertExitCode(0);
});

it('fails when a table an enabled feature needs is missing', function (): void {
    Schema::drop((string) config('laranail.authkit.lockout.table'));

    $this->artisan('laranail::authkit.doctor')
        ->expectsOutputToContain('authkit_account_lockouts')
        ->expectsOutputToContain('1 check(s) failed.')
        ->assertExitCode(1);
});

it('says nothing about a table whose feature is off', function (): void {
    config(['laranail.authkit.lockout.enabled' => false]);
    Schema::drop((string) config('laranail.authkit.lockout.table'));

    $this->artisan('laranail::authkit.doctor')->assertExitCode(0);
});

it('fails a user model that cannot hold Sanctum tokens, and warns that it cannot hold passkeys', function (): void {
    config(['laranail.authkit.user_model' => DoctorBareUser::class]);

    $this->artisan('laranail::authkit.doctor')
        ->expectsOutputToContain('must use Laravel\Sanctum\HasApiTokens')
        ->expectsOutputToContain('does not implement Laravel\Fortify\Contracts\PasskeyUser')
        ->expectsOutputToContain('1 check(s) failed.')
        ->assertExitCode(1);
});

it('fails when two-factor is on and its columns are missing', function (): void {
    config(['laranail.authkit.two_factor.enabled' => true]);

    Schema::table('users', function ($table): void {
        $table->dropColumn('two_factor_method');
    });

    $this->artisan('laranail::authkit.doctor')
        ->expectsOutputToContain('lacks two_factor_method')
        ->assertExitCode(1);
});

it('fails without an application key', function (): void {
    config(['app.key' => '']);

    $this->artisan('laranail::authkit.doctor')->expectsOutputToContain('APP_KEY is empty')->assertExitCode(1);
});

it('fails when the cache store cannot lock single-use flows', function (): void {
    LocklessStore::activate('doctorlocklessprobe');

    $this->artisan('laranail::authkit.doctor')
        ->expectsOutputToContain('cannot provide atomic locks')
        ->expectsOutputToContain('1 check(s) failed.')
        ->assertExitCode(1);
});

it('warns rather than fails when the lockless fallback is explicitly enabled', function (): void {
    LocklessStore::activate('doctorlocklessoptout');
    config(['laranail.authkit.single_use.require_lock' => false]);

    $this->artisan('laranail::authkit.doctor')
        ->expectsOutputToContain('cannot provide atomic locks')
        ->expectsOutputToContain('concurrent reuse is possible')
        ->expectsOutputToContain('Every enabled feature has what it needs.')
        ->assertExitCode(0);
});
