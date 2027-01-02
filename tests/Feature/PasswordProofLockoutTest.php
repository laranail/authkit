<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Illuminate\Validation\ValidationException;
use Illuminate\Http\Exceptions\HttpResponseException;
use Simtabi\Laranail\AuthKit\Contracts\DeleteUserInterface;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\IdentityLinkingInterface;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

trait PasswordProofEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.lockout.max_attempts', 3);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
    }
}

uses(PasswordProofEnvironment::class);

beforeEach(function (): void {
    cache()->flush();

    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => Hash::make($this->password)]);
    $this->token = $this->user->createToken('phone', ['user:update-password', 'user:read', 'user:update-profile'])->plainTextToken;
});

function locked(): bool
{
    return app(AccountLockoutInterface::class)->retryAfter(test()->user->fresh(), 'web') > 0;
}

function changePasswordFrom(string $current): TestResponse
{
    $next = TestCredentials::password('next');

    return test()->withToken(test()->token)->putJson('api/auth/user/password', [
        'current_password'      => $current,
        'password'              => $next,
        'password_confirmation' => $next,
    ]);
}

it('counts a wrong current password toward the lockout when changing the password', function (): void {
    foreach (range(1, 3) as $attempt) {
        changePasswordFrom(TestCredentials::password('wrong'));
    }

    expect(locked())->toBeTrue();
});

it('bounds guesses at the current password of a locked account', function (): void {

    foreach (range(1, 10) as $attempt) {
        changePasswordFrom(TestCredentials::password('wrong'));
    }

    // Once the guesses are spent even the right password is not looked at, so none is learned.
    changePasswordFrom($this->password)->assertStatus(429);
});

it('counts a wrong password toward the lockout when deleting the account', function (): void {
    $delete = app(DeleteUserInterface::class);

    foreach (range(1, 3) as $attempt) {
        try {
            $delete->execute($this->user->fresh(), TestCredentials::password('wrong'));
        } catch (ValidationException|TooManyRequestsHttpException|HttpResponseException) {
        }
    }

    expect(locked())->toBeTrue();
});

it('bounds guesses at the password of a locked account being deleted', function (): void {
    $delete = app(DeleteUserInterface::class);

    foreach (range(1, 10) as $attempt) {
        try {
            $delete->execute($this->user->fresh(), TestCredentials::password('wrong'));
        } catch (ValidationException|TooManyRequestsHttpException) {
        }
    }

    // Once the guesses are spent even the right password is not looked at, so none is learned.
    expect(fn () => $delete->execute($this->user->fresh(), $this->password))->toThrow(TooManyRequestsHttpException::class)
        ->and(User::query()->whereKey($this->user->getKey())->exists())->toBeTrue();
});

it('counts a wrong password toward the lockout when enrolling a second factor', function (): void {
    foreach (range(1, 3) as $attempt) {
        $this->withToken($this->token)->postJson('api/auth/user/two-factor', ['password' => TestCredentials::password('wrong')]);
    }

    expect(locked())->toBeTrue();
});

it('counts a wrong password toward the lockout when linking a provider', function (): void {
    foreach (range(1, 3) as $attempt) {
        $request = Request::create('/account/connections', 'POST', ['password' => TestCredentials::password('wrong')]);

        try {
            app(IdentityLinkingInterface::class)->issueIntent($request, $this->user->fresh(), 'web', 'github');
        } catch (Exception) {
        }
    }

    expect(locked())->toBeTrue();
});
