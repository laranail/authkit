<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/** With `two_factor.required` off, which is the default, a password-only token changes its account as before. */
trait TwoFactorNotRequiredEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(TwoFactorNotRequiredEnvironment::class);

it('leaves account changes open to a password-only token by default', function (): void {
    $password = TestCredentials::password();
    $user = User::factory()->create(['password' => Hash::make($password)]);
    $token = $user->createToken('password-only')->plainTextToken;

    $this->withToken($token)->putJson('api/auth/user/password', [
        'current_password'      => $password,
        'password'              => TestCredentials::password('replacement'),
        'password_confirmation' => TestCredentials::password('replacement'),
    ])->assertOk();
});
