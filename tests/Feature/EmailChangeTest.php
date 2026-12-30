<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Events\EmailChanged;
use Simtabi\Laranail\AuthKit\Services\EmailChange;
use Simtabi\Laranail\AuthKit\Events\EmailChangeCancelled;
use Simtabi\Laranail\AuthKit\Events\EmailChangeRequested;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Notifications\VerifyEmailChange;

beforeEach(function (): void {
    Notification::fake();
});

function emailChangeProof(): string
{
    $notification = Notification::sent(new Illuminate\Notifications\AnonymousNotifiable, VerifyEmailChange::class)->last();
    parse_str(parse_url($notification->url, PHP_URL_QUERY), $query);

    return $query['token'];
}

/** Send the next request as this token: Sanctum's guard keeps the first user it resolved otherwise. */
function emailChangeAsToken(TestCase $test, string $token): TestCase
{
    app('auth')->forgetGuards();

    return $test->withToken($token);
}

function confirmEmailChangeApiPassword(TestCase $test, string $token, ?string $purpose = null): void
{
    emailChangeAsToken($test, $token)
        ->postJson('/api/auth/user/confirm-password', ['password' => TestCredentials::password($purpose ?? 'factory')])
        ->assertOk();
}

it('keeps the active verified email until the new address is proved', function (): void {
    Event::fake([EmailChangeRequested::class, EmailChanged::class]);
    $user = User::factory()->create(['email' => 'old@example.test', 'email_verified_at' => now()->subDay()]);
    $verifiedAt = $user->email_verified_at;
    $changes = app(EmailChange::class);
    $changes->request($user, ' NEW@example.test ');

    expect($user->fresh()->email)->toBe('old@example.test')
        ->and($user->fresh()->email_verified_at->equalTo($verifiedAt))->toBeTrue()
        ->and($changes->pending($user)['email'])->toBe('new@example.test');
    Notification::assertSentOnDemand(VerifyEmailChange::class, fn ($notification, $channels, $notifiable) => $notifiable->routes['mail'] === 'new@example.test');
    Event::assertDispatchedTimes(EmailChangeRequested::class, 1);
    Event::assertNotDispatched(EmailChanged::class);

    $changes->confirm($user, emailChangeProof());

    expect($user->fresh()->email)->toBe('new@example.test')
        ->and($user->fresh()->email_verified_at->greaterThan($verifiedAt))->toBeTrue()
        ->and($changes->pending($user))->toBeNull();
    Event::assertDispatchedTimes(EmailChanged::class, 1);
    expect(fn () => $changes->confirm($user, emailChangeProof()))->toThrow(ValidationException::class);
});

it('rejects invalid expired superseded cancelled and foreign-account proofs', function (string $reason): void {
    $user = User::factory()->create(['email' => 'old@example.test']);
    $changes = app(EmailChange::class);
    $changes->request($user, 'new@example.test');
    $proof = emailChangeProof();
    match ($reason) {
        'invalid'    => $proof = bin2hex(random_bytes(32)),
        'expired'    => $this->travel(61)->minutes(),
        'superseded' => $changes->request($user, 'later@example.test'),
        'cancelled'  => $changes->cancel($user),
        'foreign'    => $user = User::factory()->create(),
        'changed'    => $user->forceFill(['email' => 'elsewhere@example.test'])->save(),
        'flushed'    => Cache::flush(),
    };
    $before = $user->fresh()->email;
    Event::fake([EmailChanged::class]);

    expect(fn () => $changes->confirm($user, $proof))->toThrow(ValidationException::class)
        ->and($user->fresh()->email)->toBe($before);
    Event::assertNotDispatched(EmailChanged::class);
})->with(['invalid', 'expired', 'superseded', 'cancelled', 'foreign', 'changed', 'flushed']);

it('checks address uniqueness case insensitively both at request and confirmation', function (bool $takenAfterRequest): void {
    $user = User::factory()->create();
    $changes = app(EmailChange::class);
    if ($takenAfterRequest) {
        $changes->request($user, 'taken@example.test');
    }
    User::factory()->create(['email' => 'TAKEN@example.test']);
    $before = $user->email;

    expect(fn () => $takenAfterRequest
        ? $changes->confirm($user, emailChangeProof())
        : $changes->request($user, 'taken@example.test'))->toThrow(ValidationException::class)
        ->and($user->fresh()->email)->toBe($before);
})->with([false, true]);

it('only accepts the most recently requested address', function (): void {
    $user = User::factory()->create();
    $changes = app(EmailChange::class);
    $changes->request($user, 'first@example.test');
    $changes->request($user, 'second@example.test');
    $changes->confirm($user, emailChangeProof());
    expect($user->fresh()->email)->toBe('second@example.test');
});

it('rejects invalid and unchanged target addresses', function (string $email): void {
    $user = User::factory()->create(['email' => 'old@example.test']);
    expect(fn () => app(EmailChange::class)->request($user, $email))->toThrow(ValidationException::class);
    Notification::assertNothingSent();
})->with(['not-an-address', '', 'OLD@example.test']);

it('renders a translated notification and supports an application verification URL', function (): void {
    config(['laranail.authkit.email_change.verification_url' => 'https://client.example.test/change?token={token}', 'laranail.authkit.email_change.expires_after_minutes' => 15]);
    $changes = app(EmailChange::class);
    $changes->request(User::factory()->create(), 'new@example.test');
    $notification = Notification::sent(new Illuminate\Notifications\AnonymousNotifiable, VerifyEmailChange::class)->last();
    expect($notification->url)->toStartWith('https://client.example.test/change?token=')
        ->and($notification->minutes)->toBe(15)
        ->and($notification->toMail(new Illuminate\Notifications\AnonymousNotifiable)->subject)->toBe('Verify your new email address');
});

it('exposes pending request verification and cancellation to authenticated API clients', function (): void {
    $user = User::factory()->create(['email' => 'old@example.test']);
    $token = $user->createToken('email-change')->plainTextToken;

    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change', ['email' => 'new@example.test'])
        ->assertStatus(423)->assertJsonPath('data.reason', 'password_confirmation_required');
    Notification::assertNothingSent();

    confirmEmailChangeApiPassword($this, $token);
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change', ['email' => 'new@example.test'])
        ->assertOk()->assertJsonPath('data.pending.email', 'new@example.test')->assertHeader('Cache-Control', 'no-store, private');
    emailChangeAsToken($this, $token)->getJson('/api/auth/user/email-change')->assertOk()->assertJsonPath('data.pending.email', 'new@example.test');
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change/verify', ['token' => emailChangeProof()])->assertOk()->assertJsonPath('data.pending', null);
    expect($user->fresh()->email)->toBe('new@example.test');

    // The change revokes the token that made it, so cancellation needs a fresh credential.
    emailChangeAsToken($this, $token)->getJson('/api/auth/user/email-change')->assertUnauthorized();
    $fresh = $user->createToken('email-change-after')->plainTextToken;
    confirmEmailChangeApiPassword($this, $fresh);
    emailChangeAsToken($this, $fresh)->postJson('/api/auth/user/email-change', ['email' => 'cancel@example.test'])->assertOk();
    Event::fake([EmailChangeCancelled::class]);
    emailChangeAsToken($this, $fresh)->deleteJson('/api/auth/user/email-change')->assertOk()->assertJsonPath('data.pending', null);
    Event::assertDispatchedTimes(EmailChangeCancelled::class, 1);
});

it('refuses email-change requests and profile updates without fresh password confirmation', function (): void {
    $user = User::factory()->create(['email' => 'old@example.test', 'name' => 'Old Name']);
    $token = $user->createToken('unconfirmed')->plainTextToken;

    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change', ['email' => 'new@example.test'])
        ->assertStatus(423)->assertJsonPath('data.reason', 'password_confirmation_required');
    emailChangeAsToken($this, $token)->putJson('/api/auth/user/profile-information', ['name' => 'Changed', 'email' => 'new@example.test'])
        ->assertStatus(423)->assertJsonPath('data.reason', 'password_confirmation_required');
    expect($user->fresh()->only(['name', 'email']))->toBe(['name' => 'Old Name', 'email' => 'old@example.test'])
        ->and(app(EmailChange::class)->pending($user))->toBeNull();
    Notification::assertNothingSent();

    // A wrong current password does not confirm the credential either.
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/confirm-password', ['password' => TestCredentials::password('wrong')])
        ->assertUnprocessable()->assertJsonValidationErrors('password');
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change', ['email' => 'new@example.test'])
        ->assertStatus(423);
});

it('accepts email changes only within the confirmation expiry, so the proof alone cannot change the address', function (): void {
    config(['laranail.authkit.password_confirmation.timeout_seconds' => 60]);
    $user = User::factory()->create(['email' => 'old@example.test']);
    $token = $user->createToken('step-up')->plainTextToken;

    confirmEmailChangeApiPassword($this, $token);
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change', ['email' => 'new@example.test'])->assertOk();
    $proof = emailChangeProof();

    $this->travel(61)->seconds();
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change/verify', ['token' => $proof])
        ->assertStatus(423)->assertJsonPath('data.reason', 'password_confirmation_required');
    expect($user->fresh()->email)->toBe('old@example.test');

    confirmEmailChangeApiPassword($this, $token);
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change/verify', ['token' => $proof])
        ->assertOk()->assertJsonPath('data.pending', null);
    expect($user->fresh()->email)->toBe('new@example.test');
});

it('revokes tokens, clears other browser sessions and rotates the remember token on a confirmed email change', function (): void {
    config()->set('session.driver', 'database');
    $user = User::factory()->create(['email' => 'old@example.test', 'remember_token' => TestCredentials::secret('remember')]);
    $remember = $user->remember_token;
    $user->createToken('laptop');
    $token = $user->createToken('phone')->plainTextToken;
    foreach (['other-browser', 'another-browser'] as $id) {
        DB::table('sessions')->insert([
            'id'         => $id, 'user_id' => $user->getKey(), 'ip_address' => '10.0.0.1',
            'user_agent' => 'Other/1.0', 'payload' => '', 'last_activity' => now()->getTimestamp(),
        ]);
    }

    confirmEmailChangeApiPassword($this, $token);
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change', ['email' => 'new@example.test'])->assertOk();
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change/verify', ['token' => emailChangeProof()])->assertOk();

    expect($user->fresh()->email)->toBe('new@example.test')
        ->and($user->tokens()->count())->toBe(0)
        ->and($user->fresh()->remember_token)->not->toBe($remember)
        ->and(DB::table('sessions')->where('user_id', $user->getKey())->count())->toBe(0);
    emailChangeAsToken($this, $token)->getJson('/api/auth/user')->assertUnauthorized();
});

it('requires API authentication', function (string $method, string $path): void {
    $this->{$method}('/api/auth/user/email-change' . $path)->assertUnauthorized();
})->with([['getJson', ''], ['postJson', ''], ['deleteJson', ''], ['getJson', '/verify'], ['postJson', '/verify']]);

it('preserves the active address when the profile API requests a change', function (): void {
    $user = User::factory()->create(['email' => 'old@example.test']);
    $token = $user->createToken('profile')->plainTextToken;
    confirmEmailChangeApiPassword($this, $token);
    emailChangeAsToken($this, $token)
        ->putJson('/api/auth/user/profile-information', ['name' => 'Updated', 'email' => 'new@example.test'])->assertSuccessful();
    expect($user->fresh()->name)->toBe('Updated')->and($user->fresh()->email)->toBe('old@example.test')
        ->and(app(EmailChange::class)->pending($user)['email'])->toBe('new@example.test');
});

it('cancels a pending email change when the password is changed or reset', function (): void {
    $changed = User::factory()->create();
    app(EmailChange::class)->request($changed, 'changed-target@example.test');
    $token = $changed->createToken('password-update')->plainTextToken;
    emailChangeAsToken($this, $token)->putJson('/api/auth/user/password', [
        'current_password'      => TestCredentials::password('factory'),
        'password'              => TestCredentials::password('replacement'),
        'password_confirmation' => TestCredentials::password('replacement'),
    ])->assertOk();
    expect(app(EmailChange::class)->pending($changed))->toBeNull();

    $reset = User::factory()->create();
    app(EmailChange::class)->request($reset, 'reset-target@example.test');
    app(Simtabi\Laranail\AuthKit\Actions\ResetUserPassword::class)->reset($reset, [
        'password'              => TestCredentials::password('reset'),
        'password_confirmation' => TestCredentials::password('reset'),
    ]);
    expect(app(EmailChange::class)->pending($reset))->toBeNull();
});

it('isolates pending records for accounts on different tables with the same identifier', function (): void {
    $user = User::factory()->create();
    $other = new User;
    $other->setTable('email_change_other_users');
    $other->forceFill(['id' => $user->getKey(), 'email' => 'other@example.test'])->save();
    $changes = app(EmailChange::class);
    $changes->request($user, 'new@example.test');
    expect($changes->pending($other))->toBeNull();
    expect(fn () => $changes->confirm($other, emailChangeProof()))->toThrow(ValidationException::class);
    expect($other->fresh()->email)->toBe('other@example.test');
});

it('invalidates pending requests when the encryption key changes', function (): void {
    $user = User::factory()->create();
    $changes = app(EmailChange::class);
    $changes->request($user, 'new@example.test');
    $proof = emailChangeProof();
    $cipher = config('app.cipher');
    app()->instance(Illuminate\Contracts\Encryption\Encrypter::class, new Illuminate\Encryption\Encrypter(
        Illuminate\Encryption\Encrypter::generateKey($cipher),
        $cipher,
    ));
    $changes = app(EmailChange::class);
    expect($changes->pending($user))->toBeNull();
    expect(fn () => $changes->confirm($user, $proof))->toThrow(ValidationException::class);
});

it('accepts a default emailed verification URL with the requesting account bearer token', function (): void {
    $user = User::factory()->create();
    app(EmailChange::class)->request($user, 'new@example.test');
    $url = Notification::sent(new Illuminate\Notifications\AnonymousNotifiable, VerifyEmailChange::class)->last()->url;
    $token = $user->createToken('verification')->plainTextToken;
    confirmEmailChangeApiPassword($this, $token);
    emailChangeAsToken($this, $token)->getJson($url)->assertOk();
    expect($user->fresh()->email)->toBe('new@example.test');
});

it('throttles email change requests independently of the API group counter', function (): void {
    $user = User::factory()->create();
    $token = $user->createToken('throttling')->plainTextToken;
    confirmEmailChangeApiPassword($this, $token);
    for ($i = 0; $i < 6; $i++) {
        emailChangeAsToken($this, $token)->getJson('/api/auth/user/email-change')->assertOk();
    }
    emailChangeAsToken($this, $token)->postJson('/api/auth/user/email-change', ['email' => 'new@example.test'])->assertTooManyRequests();
    emailChangeAsToken($this, $token)->putJson('/api/auth/user/profile-information', ['name' => 'Changed', 'email' => 'new@example.test'])->assertTooManyRequests();
    Notification::assertNothingSent();
});
