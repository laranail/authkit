<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Schema;
use Workbench\App\Models\VerifyingUser;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;

// An account a provider created holds a random password nobody knows. `password_set_at` records
// whether the holder chose one, so the last provider can be unlinked safely.

trait ChosenPasswordEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(ChosenPasswordEnvironment::class);

function chosenPasswordMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/password-change/2026_12_10_000000_add_password_columns_to_users_table.php';
}

function chosenPasswords(): ChosenPasswordsInterface
{
    return app(ChosenPasswordsInterface::class);
}

it('answers unknown until the application adds the column', function (): void {
    $user = User::factory()->create();

    expect(Schema::hasColumn('users', 'password_set_at'))->toBeFalse()
        ->and(chosenPasswords()->chosen($user))->toBeNull();

    // Recording without the column changes nothing and does not fail.
    chosenPasswords()->record($user);
    expect(chosenPasswords()->chosen($user->fresh()))->toBeNull();
});

it('adds the column once, and removes it', function (): void {
    chosenPasswordMigration()->up();
    chosenPasswordMigration()->up();

    expect(Schema::hasColumn('users', 'password_set_at'))->toBeTrue();

    chosenPasswordMigration()->down();

    expect(Schema::hasColumn('users', 'password_set_at'))->toBeFalse();
});

it('records a password chosen at registration', function (): void {
    chosenPasswordMigration()->up();
    $password = TestCredentials::password();

    $this->postJson('api/auth/register', [
        'name' => 'Esi Quaye', 'email' => 'esi@example.com', 'password' => $password, 'password_confirmation' => $password,
    ])->assertCreated();

    expect(chosenPasswords()->chosen(User::query()->where('email', 'esi@example.com')->firstOrFail()))->toBeTrue();
});

it('records a password chosen by a reset or a change, and reports one never chosen as not chosen', function (): void {
    chosenPasswordMigration()->up();
    $user = User::factory()->create(['password' => TestCredentials::password()]);

    expect(chosenPasswords()->chosen($user))->toBeFalse();

    $replacement = TestCredentials::password('replacement');
    app(ResetUserPassword::class)->reset($user, ['password' => $replacement, 'password_confirmation' => $replacement]);
    expect(chosenPasswords()->chosen($user->fresh()))->toBeTrue();

    $other = User::factory()->create(['email' => 'kofi@example.com', 'password' => TestCredentials::password()]);
    $this->actingAs($other);
    $changed = TestCredentials::password('changed');
    app(UpdateUserPassword::class)->update($other, ['current_password' => TestCredentials::password(), 'password' => $changed, 'password_confirmation' => $changed]);
    expect(chosenPasswords()->chosen($other->fresh()))->toBeTrue();
});

it('forgets a chosen password when the account is claimed by its address\'s owner', function (): void {
    chosenPasswordMigration()->up();
    config(['auth.providers.users.model' => VerifyingUser::class]);

    $user = VerifyingUser::query()->create(['name' => 'Ama Mensah', 'email' => 'ama@example.com', 'password' => TestCredentials::password()]);
    chosenPasswords()->record($user);
    expect(chosenPasswords()->chosen($user->fresh()))->toBeTrue();

    app(Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface::class)->execute($user, Simtabi\Laranail\AuthKit\Enums\AccountClaimProof::IdentityProvider);

    expect(chosenPasswords()->chosen($user->fresh()))->toBeFalse();
});
