<?php

declare(strict_types=1);

use Laravel\Sanctum\HasApiTokens;
use Illuminate\Support\Facades\Hash;
use Workbench\App\Models\VerifyingUser;
use Laravel\Sanctum\PersonalAccessToken;
use Laravel\Fortify\Contracts\PasskeyUser;
use Illuminate\Support\Facades\Notification;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Auth\Access\AuthorizationException;
use Simtabi\Laranail\AuthKit\PasskeyAuthenticatable;
use Simtabi\Laranail\AuthKit\Enums\AccountClaimProof;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Simtabi\Laranail\AuthKit\Contracts\DeleteUserInterface;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;

/** The `users` row again, holding neither Sanctum tokens nor the verification contract. */
class PlainSecondUser extends Authenticatable implements PasskeyUser
{
    use PasskeyAuthenticatable;

    protected $table = 'users';
}

/** A provider model over another table, holding tokens of its own. */
class OtherTableTokenOwner extends Authenticatable
{
    use HasApiTokens;

    protected $table = 'administrators';
}

trait SharedAccountEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('auth.providers.users.model', VerifyingUser::class);
        $app['config']->set('auth.providers.second', ['driver' => 'eloquent', 'model' => PlainSecondUser::class]);
        $app['config']->set('auth.providers.administrators', ['driver' => 'eloquent', 'model' => OtherTableTokenOwner::class]);
        $app['config']->set('laranail.authkit.login.require_verified_email', true);
        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(SharedAccountEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    $this->user = VerifyingUser::query()->findOrFail(
        VerifyingUser::factory()->create(['password' => Hash::make(TestCredentials::password())])->getKey(),
    );
    $this->second = PlainSecondUser::query()->findOrFail($this->user->getKey());

    $this->user->createToken('web');
    (new OtherTableTokenOwner)->forceFill(['id' => $this->user->getKey()])->createToken('admin');
});

function sharedTokenNames(): array
{
    return PersonalAccessToken::query()->orderBy('name')->pluck('name')->all();
}

it('revokes the row\'s Sanctum tokens through a class that holds none, and no other table\'s', function (): void {
    app(TokenIssuerRegistryInterface::class)->revokeAll($this->second);

    expect(sharedTokenNames())->toBe(['admin']);
});

it('revokes them when the account is deleted through that class', function (): void {
    app(DeleteUserInterface::class)->execute($this->second, TestCredentials::password());

    expect(sharedTokenNames())->toBe(['admin']);
});

it('reads an unproven address through either class', function (): void {
    expect(EmailVerification::pending($this->second))->toBeFalse();

    $this->user->forceFill(['email_verified_at' => null])->save();

    expect(EmailVerification::pending($this->second->fresh()))->toBeTrue()
        ->and(fn () => $this->second->fresh()->passkeys()->create([
            'name' => 'api', 'credential_id' => 'api', 'credential' => ['public-key' => 'api'],
        ]))->toThrow(AuthorizationException::class);
});

it('claims an unproven account through the class without the contract', function (): void {
    $this->user->forceFill(['email_verified_at' => null])->save();

    app(ClaimAccountInterface::class)->execute($this->second->fresh(), AccountClaimProof::PasswordReset);

    expect($this->user->fresh()->hasVerifiedEmail())->toBeTrue()
        ->and(sharedTokenNames())->toBe(['admin']);
});

it('refuses an unverified sign-in resolved as that class', function (): void {
    $this->user->forceFill(['email_verified_at' => null])->save();
    config()->set('auth.providers.users.model', PlainSecondUser::class);
    config()->set('auth.providers.verifying', ['driver' => 'eloquent', 'model' => VerifyingUser::class]);

    $response = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => TestCredentials::password()]);

    expect($response->status())->toBe(403)
        ->and($response->json('data.token'))->toBeNull();
    Notification::assertSentTimes(VerifyEmail::class, 1);
});
