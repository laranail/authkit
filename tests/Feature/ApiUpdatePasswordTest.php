<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * `PUT api/auth/user/password` with a bearer token.
 *
 * Untested until 2026-12-09, and broken all along: the current-password rule asked the configured
 * `web` guard, which holds nobody on a token request, so every change answered 422.
 */
trait ApiUpdatePasswordEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('session.driver', 'database');
    }
}

uses(ApiUpdatePasswordEnvironment::class);

beforeEach(function (): void {
    expect(TestCredentials::password('replacement'))->not->toBe(TestCredentials::password());

    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
    $this->token = $this->user->createToken('phone')->plainTextToken;
});

function apiPasswordChange(string $current): array
{
    return [
        'current_password'      => $current,
        'password'              => TestCredentials::password('replacement'),
        'password_confirmation' => TestCredentials::password('replacement'),
    ];
}

it('changes the password over a bearer token', function (): void {
    $this->withToken($this->token)->putJson('api/auth/user/password', apiPasswordChange(TestCredentials::password()))
        ->assertOk();

    expect(Hash::check(TestCredentials::password('replacement'), $this->user->fresh()->password))->toBeTrue();
});

it('refuses a wrong current password', function (): void {
    $this->withToken($this->token)->putJson('api/auth/user/password', apiPasswordChange(TestCredentials::password('wrong')))
        ->assertUnprocessable()
        ->assertJsonValidationErrors('current_password');

    expect(Hash::check(TestCredentials::password(), $this->user->fresh()->password))->toBeTrue();
});

it('revokes every token and signs every browser out', function (): void {
    $this->user->createToken('laptop');
    DB::table('sessions')->insert([
        'id'         => 'stolen-laptop', 'user_id' => $this->user->getKey(), 'ip_address' => '10.0.0.1',
        'user_agent' => 'Other/1.0', 'payload' => '', 'last_activity' => time(),
    ]);

    $this->withToken($this->token)->putJson('api/auth/user/password', apiPasswordChange(TestCredentials::password()))
        ->assertOk();

    expect($this->user->tokens()->count())->toBe(0)
        ->and(DB::table('sessions')->where('user_id', $this->user->getKey())->count())->toBe(0);
});
