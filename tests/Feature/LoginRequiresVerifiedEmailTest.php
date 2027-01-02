<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Testing\TestResponse;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Simtabi\Laranail\AuthKit\Enums\AuthStatus;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Simtabi\Laranail\AuthKit\Events\AuthenticationFailed;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * `login.require_verified_email` refuses a sign-in whose address is unproven.
 *
 * The refusal is its own status, not a failure: a client told the credentials were wrong would show
 * "invalid credentials" to somebody who needs to read their email. It is also the resend -- the
 * endpoint that resends sits behind an API token, and a client refused a sign-in holds none, so
 * rather than mint a token for an account that has not proved its address, the refused attempt
 * sends the mail, within a cooldown.
 *
 * The workbench user model does not implement `MustVerifyEmail`, which is exactly the shape an
 * application that does not verify addresses has, so the gate is tested against a model that does.
 */
final class VerifyingUser extends User implements MustVerifyEmail
{
    use Illuminate\Auth\MustVerifyEmail;

    protected $table = 'users';
}

trait VerifiesEmailOnLogin
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('auth.providers.users.model', VerifyingUser::class);
    }
}

uses(VerifiesEmailOnLogin::class);

beforeEach(function (): void {
    Notification::fake();

    $this->password = TestCredentials::password();
    $this->user = User::factory()->create([
        'password'          => bcrypt($this->password),
        'email_verified_at' => null,
    ]);
});

function attemptUnverifiedSignIn(array $overrides = []): TestResponse
{
    return test()->postJson('api/auth/login', $overrides + [
        'email'    => test()->user->email,
        'password' => test()->password,
    ]);
}

it('lets an unproven address sign in while the setting is off', function (): void {
    // The control. Without it, every case below would pass just as well on a package that refuses
    // every unverified sign-in whatever the setting says.
    expect(config('laranail.authkit.login.require_verified_email'))->toBeFalse();

    $response = attemptUnverifiedSignIn();

    $response->assertOk()->assertJsonPath('status', 'success');
    expect($response->json('data.token'))->toBeString();
    Notification::assertNothingSent();
});

it('refuses an unproven address and sends the verification mail', function (): void {
    config()->set('laranail.authkit.login.require_verified_email', true);

    $response = attemptUnverifiedSignIn();

    $response->assertForbidden()
        ->assertJsonPath('status', 'email_unconfirmed')
        ->assertJsonPath('data.verification_sent', true)
        ->assertHeader('Cache-Control', 'no-store, private');

    // No token anywhere in the body, read over the whole serialised response rather than at the
    // key a token is expected at: a refusal that leaked one under another name would still pass a
    // key-by-key check.
    expect($response->getContent())->not->toContain('token');

    Notification::assertSentTo(VerifyingUser::query()->findOrFail($this->user->id), VerifyEmail::class);
});

it('still signs in once the address is proven', function (): void {
    config()->set('laranail.authkit.login.require_verified_email', true);
    $this->user->forceFill(['email_verified_at' => now()])->save();

    $response = attemptUnverifiedSignIn();

    $response->assertOk()->assertJsonPath('status', 'success');
    expect($response->json('data.token'))->toBeString();
    Notification::assertNothingSent();
});

it('answers a wrong password as a failure, never as an unproven address', function (): void {
    // Otherwise the refusal is an oracle: it would confirm that an address is registered, and that
    // its account has not verified, to anybody who guesses at it.
    config()->set('laranail.authkit.login.require_verified_email', true);

    $response = attemptUnverifiedSignIn(['password' => TestCredentials::password('other')]);

    expect($response->status())->not->toBe(403);
    expect($response->json('status'))->not->toBe('email_unconfirmed');
    Notification::assertNothingSent();
});

it('sends one mail per cooldown, and says when the next one may be sent', function (): void {
    config()->set('laranail.authkit.login.require_verified_email', true);
    config()->set('laranail.authkit.login.verification_resend_cooldown_seconds', 120);

    $first = attemptUnverifiedSignIn();
    $second = attemptUnverifiedSignIn();

    $first->assertForbidden()->assertJsonPath('data.verification_sent', true);
    expect($first->json('data.resend_available_in'))->toBe(120);

    $second->assertForbidden()->assertJsonPath('data.verification_sent', false);
    expect($second->json('data.resend_available_in'))->toBeGreaterThan(0);

    // One mail for two refused attempts: the mailbox is what the cooldown spares.
    Notification::assertSentToTimes(VerifyingUser::query()->findOrFail($this->user->id), VerifyEmail::class, 1);
});

it('sends one on every attempt when the cooldown is zero', function (): void {
    config()->set('laranail.authkit.login.require_verified_email', true);
    config()->set('laranail.authkit.login.verification_resend_cooldown_seconds', 0);

    attemptUnverifiedSignIn();
    attemptUnverifiedSignIn();

    Notification::assertSentToTimes(VerifyingUser::query()->findOrFail($this->user->id), VerifyEmail::class, 2);
    expect(attemptUnverifiedSignIn()->json('data.resend_available_in'))->toBeNull();
});

it('does not spend the login rate limit on a refused sign-in', function (): void {
    // The password was right. Counting the attempt would lock the account out of the one thing it
    // can still do: read its email and come back. Five is the default max_attempts.
    config()->set('laranail.authkit.login.require_verified_email', true);

    foreach (range(1, 6) as $ignored) {
        attemptUnverifiedSignIn()->assertForbidden();
    }

    $this->user->forceFill(['email_verified_at' => now()])->save();

    attemptUnverifiedSignIn()->assertOk()->assertJsonPath('status', 'success');
});

it('dispatches the failure with its own reason', function (): void {
    config()->set('laranail.authkit.login.require_verified_email', true);
    Event::fake([AuthenticationFailed::class]);

    attemptUnverifiedSignIn();

    Event::assertDispatched(
        AuthenticationFailed::class,
        fn (AuthenticationFailed $event): bool => $event->reason === 'email_unconfirmed',
    );
});

it('cannot refuse a model that does not verify addresses', function (): void {
    // An application whose model does not implement MustVerifyEmail has no unproven addresses, so
    // the setting has nothing to act on and must not refuse everybody instead.
    config()->set('laranail.authkit.login.require_verified_email', true);
    config()->set('auth.providers.users.model', User::class);

    attemptUnverifiedSignIn()->assertOk()->assertJsonPath('status', 'success');
    Notification::assertNothingSent();
});

it('is the status the enum names, and the result carries the account', function (): void {
    expect(AuthStatus::Unconfirmed->value)->toBe('unconfirmed');

    $result = AuthResult::unconfirmed($this->user, verificationSent: true, resendAvailableInSeconds: 30);

    expect($result->isPassed())->toBeFalse();
    expect($result->authenticated()->getAuthIdentifier())->toBe($this->user->getKey());
    expect($result->verificationSent)->toBeTrue();
    expect($result->resendAvailableInSeconds)->toBe(30);
    expect($result->retryAfterSeconds)->toBeNull('the resend time must not be reported as a login retry');
});
