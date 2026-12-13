<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Workbench\App\Models\VerifyingUser;
use Laravel\Fortify\FortifyServiceProvider;
use Laravel\Sanctum\SanctumServiceProvider;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\PasswordHistory\Models\PasswordState;
use Simtabi\Laranail\AuthKit\Contracts\DeleteUserInterface;
use Simtabi\Laranail\AuthKit\Events\PasswordChangeRequired;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\PasswordHistory\Models\PasswordHistory;
use Simtabi\Laranail\PasswordHistory\Support\PasswordOrigin;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordStateStore;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordHistoryStore;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;
use Simtabi\Laranail\PasswordHistory\Providers\PasswordHistoryServiceProvider;

/**
 * The forced-change flag and the chosen-password fact, kept in laranail/password-history's per-account
 * state row instead of two columns on the application's own users table.
 *
 * Nothing here adds a column: the first case says so, so a later change that reintroduces one fails
 * here rather than in an application's schema. The columns, and the package being absent, are covered
 * by the older tests, which run without the package's provider.
 */
trait PasswordStateEnvironment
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
        $app['config']->set('session.driver', 'database');
    }
}

uses(PasswordStateEnvironment::class);

function passwordStates(): PasswordStateStore
{
    $store = app(PasswordHistoryStore::class);
    expect($store)->toBeInstanceOf(PasswordStateStore::class);

    return $store;
}

function legacyPasswordMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/password-change/2026_12_10_000000_add_password_columns_to_users_table.php';
}

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
});

it('keeps both facts without adding a column to the users table', function (): void {
    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeFalse()
        ->and(Schema::hasColumn('users', 'password_set_at'))->toBeFalse();

    app(ChosenPasswordsInterface::class)->record($this->user);
    $chosen = PasswordState::query()->where('user_id', $this->user->getKey())->firstOrFail();

    expect($chosen->getAttribute('origin'))->toBe('chosen')->and($chosen->getAttribute('set_at'))->not->toBeNull();

    app(PasswordChangeRequirementsInterface::class)->flag($this->user, 'leak');
    $flagged = PasswordState::query()->where('user_id', $this->user->getKey())->firstOrFail();

    // One row for the account, holding both facts.
    expect(PasswordState::query()->count())->toBe(1)
        ->and($flagged->getAttribute('change_required_at'))->not->toBeNull()
        ->and($flagged->getAttribute('change_required_reason'))->toBe('leak')
        ->and($flagged->getAttribute('origin'))->toBe('chosen')
        ->and(Schema::hasColumn('users', 'password_change_required_at'))->toBeFalse();
});

it('flags from the command, announces it once and keeps the first reason and time', function (): void {
    Event::fake([PasswordChangeRequired::class]);

    $this->artisan('laranail::authkit.require-password-change', ['user' => $this->user->email, 'reason' => 'found in a paste'])->assertExitCode(0);

    $first = passwordStates()->snapshot($this->user)->changeRequiredAt;
    expect($first)->not->toBeNull()
        ->and(passwordStates()->snapshot($this->user)->changeRequiredReason)->toBe('found in a paste')
        ->and(app(PasswordChangeRequirementsInterface::class)->isRequired($this->user))->toBeTrue();

    $this->travel(5)->minutes();
    $this->artisan('laranail::authkit.require-password-change', ['user' => $this->user->email, 'reason' => 'again'])
        ->expectsOutputToContain('already')
        ->assertExitCode(0);

    expect(passwordStates()->snapshot($this->user)->changeRequiredAt)->toEqual($first)
        ->and(passwordStates()->snapshot($this->user)->changeRequiredReason)->toBe('found in a paste');
    Event::assertDispatchedTimes(PasswordChangeRequired::class, 1);
});

it('lifts the flag when the password is updated or reset', function (string $how): void {
    app(PasswordChangeRequirementsInterface::class)->flag($this->user, 'leak');
    $this->actingAs($this->user);

    $input = ['password' => TestCredentials::password('replacement'), 'password_confirmation' => TestCredentials::password('replacement')];

    $how === 'reset'
        ? app(ResetUserPassword::class)->reset($this->user, $input)
        : app(UpdateUserPassword::class)->update($this->user, [...$input, 'current_password' => TestCredentials::password()]);

    expect(passwordStates()->snapshot($this->user)->changeRequired())->toBeFalse()
        ->and(app(PasswordChangeRequirementsInterface::class)->isRequired($this->user->fresh()))->toBeFalse();
})->with(['reset', 'update']);

it('flags a breached password at sign-in', function (): void {
    config()->set('laranail.authkit.passwords.require_change_when_breached', true);
    $this->pwnedRangeBody = substr(strtoupper(sha1(TestCredentials::password())), 5) . ":42\r\n" . str_repeat('0', 35) . ':0';

    $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => TestCredentials::password()])->assertOk();

    expect(passwordStates()->snapshot($this->user)->changeRequiredReason)->toBe('breached');
});

it('knows nothing about a password nobody recorded, and does not guess', function (): void {
    expect(app(ChosenPasswordsInterface::class)->chosen($this->user))->toBeNull()
        ->and(app(PasswordChangeRequirementsInterface::class)->isRequired($this->user))->toBeFalse();
});

it('records a password chosen at registration, by a reset and by a change', function (): void {
    $password = TestCredentials::password('registered');
    $this->postJson('api/auth/register', ['name' => 'Esi Quaye', 'email' => 'esi@example.com', 'password' => $password, 'password_confirmation' => $password])->assertCreated();

    $registered = User::query()->where('email', 'esi@example.com')->firstOrFail();
    expect(passwordStates()->snapshot($registered)->origin)->toBe(PasswordOrigin::Chosen)
        ->and(app(ChosenPasswordsInterface::class)->chosen($registered))->toBeTrue();

    app(ResetUserPassword::class)->reset($this->user, ['password' => TestCredentials::password('reset'), 'password_confirmation' => TestCredentials::password('reset')]);
    expect(app(ChosenPasswordsInterface::class)->chosen($this->user->fresh()))->toBeTrue();

    $other = User::factory()->create(['email' => 'kofi@example.com', 'password' => Hash::make(TestCredentials::password())]);
    $this->actingAs($other);
    app(UpdateUserPassword::class)->update($other, ['current_password' => TestCredentials::password(), 'password' => TestCredentials::password('changed'), 'password_confirmation' => TestCredentials::password('changed')]);
    expect(app(ChosenPasswordsInterface::class)->chosen($other->fresh()))->toBeTrue();
});

it('forgets a chosen password when the account is claimed by its address\'s owner', function (): void {
    config(['auth.providers.users.model' => VerifyingUser::class]);

    $user = VerifyingUser::query()->create(['name' => 'Ama Mensah', 'email' => 'ama@example.com', 'password' => TestCredentials::password()]);
    app(ChosenPasswordsInterface::class)->record($user);
    expect(app(ChosenPasswordsInterface::class)->chosen($user->fresh()))->toBeTrue();

    app(Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface::class)->execute($user, Simtabi\Laranail\AuthKit\Enums\AccountClaimProof::IdentityProvider);

    expect(app(ChosenPasswordsInterface::class)->chosen($user->fresh()))->toBeFalse()
        ->and(passwordStates()->snapshot($user)->origin)->toBe(PasswordOrigin::Generated);
});

it('remembers the replaced password of an account whose origin nobody recorded', function (): void {
    config()->set('laranail.authkit.passwords.history', true);

    app(ResetUserPassword::class)->reset($this->user, ['password' => TestCredentials::password('second'), 'password_confirmation' => TestCredentials::password('second')]);

    // The factory's password is on record: no account is assumed to hold a password nobody chose.
    expect(PasswordHistory::query()->count())->toBe(1);
});

it('remembers no password the system generated', function (): void {
    config()->set('laranail.authkit.passwords.history', true);
    passwordStates()->passwordChanged($this->user, null, PasswordOrigin::Generated);

    app(ResetUserPassword::class)->reset($this->user->fresh(), ['password' => TestCredentials::password('second'), 'password_confirmation' => TestCredentials::password('second')]);
    expect(PasswordHistory::query()->count())->toBe(0);

    // The holder chose 'second', so replacing it is remembered.
    app(ResetUserPassword::class)->reset($this->user->fresh(), ['password' => TestCredentials::password('third'), 'password_confirmation' => TestCredentials::password('third')]);
    expect(PasswordHistory::query()->count())->toBe(1);
});

it('removes the state row with the account, beside the history it already removed', function (): void {
    config()->set('laranail.authkit.passwords.history', true);
    app(ResetUserPassword::class)->reset($this->user, ['password' => TestCredentials::password('second'), 'password_confirmation' => TestCredentials::password('second')]);
    app(PasswordChangeRequirementsInterface::class)->flag($this->user->fresh(), 'leak');

    expect(PasswordState::query()->count())->toBe(1)->and(PasswordHistory::query()->count())->toBe(1);

    app(DeleteUserInterface::class)->execute($this->user->fresh(), TestCredentials::password('second'));

    expect(PasswordState::query()->count())->toBe(0)->and(PasswordHistory::query()->count())->toBe(0);
});

it('clears a flag the account carried when it is claimed, because the password it was about is gone', function (): void {
    config(['auth.providers.users.model' => VerifyingUser::class]);

    $user = VerifyingUser::query()->create(['name' => 'Ama Mensah', 'email' => 'ama@example.com', 'password' => TestCredentials::password()]);
    app(ChosenPasswordsInterface::class)->record($user);
    app(PasswordChangeRequirementsInterface::class)->flag($user, 'leak');

    app(Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface::class)->execute($user, Simtabi\Laranail\AuthKit\Enums\AccountClaimProof::IdentityProvider);

    // The claim removes the account's state row with the history it purges, as deleting does, and then
    // records the password it wrote as one nobody chose. Before the state row, the flag survived a
    // claim; docs/upgrading.md says it no longer does.
    expect(passwordStates()->snapshot($user)->origin)->toBe(PasswordOrigin::Generated)
        ->and(passwordStates()->snapshot($user)->changeRequired())->toBeFalse()
        ->and(app(PasswordChangeRequirementsInterface::class)->isRequired($user->fresh()))->toBeFalse();
});

describe('an application that already ran the deprecated migration', function (): void {
    beforeEach(function (): void {
        legacyPasswordMigration()->up();
    });

    afterEach(function (): void {
        legacyPasswordMigration()->down();
    });

    it('keeps an account flagged through the column flagged, and lifts it with a new password', function (): void {
        $this->user->forceFill(['password_change_required_at' => now()])->save();

        expect(app(PasswordChangeRequirementsInterface::class)->isRequired($this->user->fresh()))->toBeTrue()
            // Already flagged, so flagging again announces nothing and writes no second record.
            ->and(app(PasswordChangeRequirementsInterface::class)->flag($this->user->fresh(), 'again'))->toBeFalse()
            ->and(PasswordState::query()->count())->toBe(0);

        app(ResetUserPassword::class)->reset($this->user->fresh(), ['password' => TestCredentials::password('second'), 'password_confirmation' => TestCredentials::password('second')]);

        expect(app(PasswordChangeRequirementsInterface::class)->isRequired($this->user->fresh()))->toBeFalse()
            ->and($this->user->fresh()->password_change_required_at)->toBeNull();
    });

    it('lifts a flag held by both the row and the column', function (): void {
        app(PasswordChangeRequirementsInterface::class)->flag($this->user, 'leak');
        $this->user->forceFill(['password_change_required_at' => now()])->save();

        app(PasswordChangeRequirementsInterface::class)->clear($this->user->fresh());

        expect(app(PasswordChangeRequirementsInterface::class)->isRequired($this->user->fresh()))->toBeFalse();
    });

    it('reads a password chosen through the column until the row says otherwise', function (): void {
        $this->user->forceFill(['password_set_at' => now()])->save();

        expect(app(ChosenPasswordsInterface::class)->chosen($this->user->fresh()))->toBeTrue();

        // The row is newer than the column and wins: the system replaced the password.
        passwordStates()->passwordChanged($this->user, null, PasswordOrigin::Generated);
        expect(app(ChosenPasswordsInterface::class)->chosen($this->user->fresh()))->toBeFalse();
    });

    it('writes the row, and not the column, when a password is chosen', function (): void {
        app(ChosenPasswordsInterface::class)->record($this->user);

        expect($this->user->fresh()->password_set_at)->toBeNull()
            ->and(passwordStates()->snapshot($this->user)->chosen())->toBeTrue();
    });

    it('forgets the column too when the account is claimed, so it cannot read as chosen again', function (): void {
        $this->user->forceFill(['password_set_at' => now()])->save();

        app(ChosenPasswordsInterface::class)->forget($this->user->fresh());

        expect($this->user->fresh()->password_set_at)->toBeNull()
            ->and(app(ChosenPasswordsInterface::class)->chosen($this->user->fresh()))->toBeFalse();
    });
});
