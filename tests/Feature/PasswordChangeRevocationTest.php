<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use PragmaRX\Google2FA\Google2FA;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;

trait PasswordChangeRevocationEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
    }
}

uses(PasswordChangeRevocationEnvironment::class);

beforeEach(function (): void {
    cache()->flush();

    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => Hash::make($this->password)]);
});

function changeOwnPassword(): void
{
    $next = TestCredentials::password('next');

    test()->actingAs(test()->user->fresh(), 'web');

    app(UpdateUserPassword::class)->update(test()->user->fresh(), [
        'current_password'      => test()->password,
        'password'              => $next,
        'password_confirmation' => $next,
    ], 'web');
}

it('ends outstanding reset links when the holder changes the password', function (): void {
    $token = Password::broker()->createToken($this->user);

    changeOwnPassword();

    expect(Password::broker()->tokenExists($this->user->fresh(), $token))->toBeFalse();
});
