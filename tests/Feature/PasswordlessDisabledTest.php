<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Notification;

/**
 * Off by default, and off means the endpoints are absent rather than refusing.
 *
 * In the shape of `EmailChangeApiDisabledTest`. Nothing is ever *enrolled* in sign-in by code, so
 * unlike `two_factor.enabled` this flag has no account state it could be waiving -- which is why a
 * plain route gate is the right mechanism here and the wrong one for a second factor.
 */
trait PasswordlessLeftOff
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(PasswordlessLeftOff::class);

it('registers neither endpoint by default', function (): void {
    Notification::fake();

    $user = User::factory()->create();

    $this->postJson('api/auth/passwordless/start', ['email' => $user->email, 'channel' => 'email'])
        ->assertStatus(404);

    $this->postJson('api/auth/passwordless/verify', ['challenge_token' => str_repeat('a', 64), 'code' => '123456'])
        ->assertStatus(404);

    Notification::assertNothingSent();
});

it('leaves password login untouched', function (): void {
    expect(app('router')->getRoutes()->hasNamedRoute('laranail-auth-api.login'))->toBeTrue()
        ->and(app('router')->getRoutes()->hasNamedRoute('laranail-auth-api.passwordless.start'))->toBeFalse();
});
