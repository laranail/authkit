<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Laravel\Sanctum\HasApiTokens;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Workbench\App\Models\VerifyingUser;
use Laravel\Sanctum\PersonalAccessToken;
use Laravel\Fortify\Contracts\PasskeyUser;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Validation\ValidationException;
use Illuminate\Auth\Access\AuthorizationException;
use Simtabi\Laranail\AuthKit\Traits\RegistersUsers;
use Simtabi\Laranail\AuthKit\PasskeyAuthenticatable;
use Simtabi\Laranail\AuthKit\Enums\AccountClaimProof;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Simtabi\Laranail\AuthKit\Traits\AuthenticatesUsers;
use Simtabi\Laranail\AuthKit\Contracts\DeleteUserInterface;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\ClaimAccountInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractRegisterController;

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

it('sends and accepts a verification code through the class without the contract', function (): void {
    $this->user->forceFill(['email_verified_at' => null])->save();
    $token = $this->second->fresh();
    $this->actingAs($token, 'sanctum');

    $this->postJson('api/auth/email/verification-code')->assertStatus(202);

    $code = null;
    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$code): bool {
        $code = $notification->code;

        return true;
    });

    $this->postJson('api/auth/email/verify/code', ['code' => $code])->assertOk();

    expect($this->user->fresh()->hasVerifiedEmail())->toBeTrue();
});

it('sends the confirmation mail to a registrant of the class without the contract', function (): void {
    $this->user->forceFill(['email_verified_at' => null])->save();

    $host = new class
    {
        use RegistersUsers;

        public function send(Illuminate\Contracts\Auth\Authenticatable $user): void
        {
            $this->sendConfirmationToUser($user);
        }
    };

    $host->send($this->second->fresh());

    Notification::assertSentTimes(VerifyEmail::class, 1);
});

it('sends a registrant of the class without the contract to the verification notice', function (): void {
    $this->user->forceFill(['email_verified_at' => null])->save();
    Route::get('/verify-notice', static fn (): string => 'notice')->name('verification.notice');
    Route::getRoutes()->refreshNameLookups();

    $controller = new class(app(Dispatcher::class)) extends AbstractRegisterController
    {
        public function afterRegistration(Illuminate\Contracts\Auth\Authenticatable $user): mixed
        {
            return $this->registered(request(), $user);
        }
    };

    expect($controller->afterRegistration($this->second->fresh())->getTargetUrl())->toEndWith('/verify-notice');
});

it('sends and follows a verification link through the class without the contract', function (): void {
    $this->user->forceFill(['email_verified_at' => null])->save();
    $this->actingAs($this->second->fresh(), 'sanctum');

    $this->postJson('api/auth/email/verification-notification')->assertOk();
    Notification::assertSentTimes(VerifyEmail::class, 1);

    $this->getJson(URL::temporarySignedRoute(AuthKit::apiRouteNamePrefix() . 'verification.verify', now()->addHour(), [
        'id' => $this->user->getKey(), 'hash' => sha1((string) $this->user->email),
    ]))->assertOk();

    expect($this->user->fresh()->hasVerifiedEmail())->toBeTrue();
});

it('resends the link from the sign-in and reset traits through the class without the contract', function (): void {
    $this->user->forceFill(['email_verified_at' => null])->save();
    $second = $this->second->fresh();

    $signIn = new class
    {
        use AuthenticatesUsers;

        public function check(Illuminate\Contracts\Auth\Authenticatable $user): void
        {
            $this->assertAddressIsProven($user);
        }

        protected function guard(): StatefulGuard
        {
            return auth('web');
        }

        protected function credentials(Request $request): array
        {
            return [];
        }
    };

    expect(fn () => $signIn->check($second))->toThrow(ValidationException::class);
    Notification::assertSentTimes(VerifyEmail::class, 1);
});
