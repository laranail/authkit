<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Laravel\Sanctum\PersonalAccessToken;
use Laravel\Fortify\Contracts\PasskeyUser;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Simtabi\Laranail\AuthKit\Models\Passkey;
use Laravel\Passkeys\PasskeysServiceProvider;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Simtabi\Laranail\AuthKit\PasskeyAuthenticatable;
use Simtabi\Laranail\AuthKit\Enums\AccountClaimProof;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Laravel\Passkeys\Exceptions\InvalidPasskeyException;
use Simtabi\Laranail\AuthKit\Actions\VerifyOwnedPasskey;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Simtabi\Laranail\AuthKit\Contracts\DeleteUserInterface;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface;
use Simtabi\Laranail\AuthKit\Tests\Support\SoftwareAuthenticator;

/** A second class over the `users` table, configured as a provider: authkit-oauth's `PassportUser`. */
class SecondClassUser extends Authenticatable implements MustVerifyEmail, PasskeyUser
{
    use PasskeyAuthenticatable;

    protected $table = 'users';
}

/** A provider model over another table: its ids say nothing about a `users` row. */
class OtherTableOwner extends SecondClassUser
{
    protected $table = 'administrators';
}

trait SharedTablePasskeyEnvironment
{
    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), PasskeysServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('auth.providers.second', ['driver' => 'eloquent', 'model' => SecondClassUser::class]);
        $app['config']->set('auth.providers.administrators', ['driver' => 'eloquent', 'model' => OtherTableOwner::class]);
    }
}

uses(SharedTablePasskeyEnvironment::class);

function passkeyFor(User|SecondClassUser|OtherTableOwner $owner, string $credential): Passkey
{
    return $owner->passkeys()->create([
        'name'          => $credential,
        'credential_id' => $credential,
        'credential'    => ['public-key' => $credential],
    ]);
}

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $this->second = SecondClassUser::query()->findOrFail($this->user->getKey());
});

it('shows one account\'s passkeys to every provider model over its row', function (): void {
    passkeyFor($this->user, 'web');
    passkeyFor($this->second, 'api');

    expect($this->user->passkeys()->count())->toBe(2)
        ->and($this->second->passkeys()->count())->toBe(2)
        ->and(SecondClassUser::query()->with('passkeys')->sole()->passkeys)->toHaveCount(2)
        ->and(SecondClassUser::query()->withCount('passkeys')->sole()->passkeys_count)->toBe(2);
});

it('keeps another table\'s passkeys apart, and another table from these', function (): void {
    $admin = (new OtherTableOwner)->newFromBuilder($this->user->getAttributes());
    passkeyFor($this->user, 'web');
    $theirs = passkeyFor($this->second, 'api');
    $foreign = Passkey::withoutEvents(fn () => passkeyFor($admin, 'admin'));

    $foreign->setRelation('user', $admin);

    expect($this->user->passkeys()->count())->toBe(2)
        ->and($admin->passkeys()->pluck('id')->all())->toBe([$foreign->getKey()])
        ->and(fn () => app(VerifyPasskey::class)->ensurePasskeyBelongsToUser($foreign, $this->user))
        ->toThrow(InvalidPasskeyException::class)
        ->and(fn () => app(VerifyPasskey::class)->ensurePasskeyBelongsToUser($theirs, $admin))
        ->toThrow(InvalidPasskeyException::class)
        ->and(fn () => (new VerifyOwnedPasskey(User::class))->ensurePasskeyBelongsToUser($foreign, null))
        ->toThrow(InvalidPasskeyException::class);
});

it('removes passkeys registered under either class when the account is deleted', function (string $via): void {
    passkeyFor($this->user, 'web');
    passkeyFor($this->second, 'api');

    app(DeleteUserInterface::class)->execute($this->{$via}, TestCredentials::password());

    expect(Passkey::query()->count())->toBe(0);
})->with(['user', 'second']);

it('removes the registrant\'s passkeys under either class when the account is claimed', function (): void {
    Passkey::withoutEvents(fn () => passkeyFor($this->user, 'web'));
    $this->second->forceFill(['email_verified_at' => null])->save();

    app(ClaimAccountInterface::class)->execute($this->second, AccountClaimProof::PasswordReset);

    expect(Passkey::query()->count())->toBe(0);
});

it('confirms with a passkey registered under the other class', function (): void {
    $passkey = passkeyFor($this->second, 'api');

    app(VerifyPasskey::class)->ensurePasskeyBelongsToUser($passkey, $this->user);

    expect($passkey->user)->toBe($this->user);
});

it('deletes a passkey registered under the other class from the browser', function (): void {
    FortifyRoutes::mount();
    $passkey = passkeyFor($this->second, 'api');

    $this->actingAs($this->user, 'web')
        ->withSession(['auth.password_confirmed_at' => time()])
        ->deleteJson(route('passkey.destroy', $passkey))
        ->assertOk();

    expect(Passkey::query()->count())->toBe(0);
});

it('signs in with a passkey registered under the other class', function (string $channel): void {
    $authenticator = new SoftwareAuthenticator((string) config('passkeys.allowed_origins.0'));
    $token = $this->user->createToken('phone')->plainTextToken;

    $this->withToken($token)->postJson('api/auth/user/confirm-password', ['password' => TestCredentials::password()])->assertOk();
    $begin = $this->withToken($token)->postJson('api/auth/user/passkeys/options')->assertOk()->json('data');
    $this->withToken($token)->postJson('api/auth/user/passkeys', [
        'name'           => 'Phone',
        'ceremony_token' => $begin['ceremony_token'],
        'credential'     => $authenticator->register($begin['options']),
    ])->assertCreated();

    // As the other class's API would have stored it.
    Passkey::query()->update(['passkeyable_type' => SecondClassUser::class]);
    app('auth')->forgetGuards();
    $this->withoutToken();

    if ($channel === 'api') {
        $login = $this->postJson('api/auth/passkeys/login/options')->assertOk()->json('data');

        $response = $this->postJson('api/auth/passkeys/login', [
            'ceremony_token' => $login['ceremony_token'],
            'credential'     => $authenticator->assert($login['options']),
        ])->assertOk();

        expect(PersonalAccessToken::findToken($response->json('data.token'))?->tokenable_type)->toBe(User::class);

        return;
    }

    FortifyRoutes::mount();
    $options = $this->getJson(route('passkey.login-options'))->assertOk()->json('options');

    $this->postJson(route('passkey.login'), ['credential' => $authenticator->assert($options)])->assertOk();

    expect(auth('web')->user())->toBeInstanceOf(User::class)
        ->and(auth('web')->id())->toBe($this->user->getKey());
})->with(['web', 'api']);
