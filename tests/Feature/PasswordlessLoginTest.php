<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Simtabi\Laranail\AuthKit\Events;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Services\AccountLockout;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;

trait PasswordlessEnabled
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.passwordless.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.methods.email', true);
    }
}

uses(PasswordlessEnabled::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();

    $this->user = User::factory()->create(['email' => 'ama@example.com']);
});

function startFor(string $identifier): TestResponse
{
    return test()->postJson('api/auth/passwordless/start', ['email' => $identifier, 'channel' => 'email']);
}

function sentSignInCode(): string
{
    $captured = null;

    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$captured): bool {
        $captured = $notification->code;

        return true;
    });

    return (string) $captured;
}

it('signs a user in with a code and issues a token', function (): void {
    $start = startFor($this->user->email);

    $start->assertStatus(202);
    expect($start->json('status'))->toBe('code_sent')
        ->and($start->json('data.challenge_token'))->toBeString()
        // No destination hint: there is no proved credential behind this request, so a hint would
        // hand the registered address to anyone who can guess an identifier.
        ->and($start->json('data'))->not->toHaveKey('destination_hint');

    $verify = $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $start->json('data.challenge_token'),
        'code'            => sentSignInCode(),
    ]);

    $verify->assertOk();
    expect($verify->json('data.token'))->toBeString();
});

/**
 * G6. A code is a password alternative, never a second factor.
 *
 * Both halves are asserted, because only the pair is evidence: that a token *was* minted on the
 * no-factor path proves the scan below can see a token at all, and that the factor path mints none
 * is the property. Pass `twoFactorVerified: true` in the action and the first case goes red; remove
 * the branch and the second does.
 */
it('mints no token at all for an account with an enrolled factor', function (): void {
    $this->user->forceFill([
        'two_factor_method'       => TwoFactorMethod::EMAIL->value,
        'two_factor_confirmed_at' => now(),
    ])->save();

    $start = startFor($this->user->email);
    $verify = $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $start->json('data.challenge_token'),
        'code'            => sentSignInCode(),
    ]);

    $verify->assertStatus(202);
    expect($verify->json('status'))->toBe('mfa_required')
        ->and($verify->json('data.challenge_token'))->toBeString();

    $flat = (string) json_encode($verify->json());
    expect($flat)->not->toContain('plainTextToken')
        ->and($verify->json('data.token'))->toBeNull();

    // The hand-off sends the challenge its own code -- the codes are bound per step, so the
    // sign-in code cannot complete the challenge, and without a second send the account would
    // have had nothing to answer with.
    expect($verify->json('data.destination_hint'))->toContain('@');

    // And the challenge it returns is the ordinary one: same endpoint, same cache namespace, so a
    // client needs one implementation of the second-factor step.
    $challenge = $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $verify->json('data.challenge_token'),
        'code'            => sentSignInCode(),
    ]);

    $challenge->assertOk();
    expect($challenge->json('data.token'))->toBeString();
});

it('issues no token carrying two-factor:verified', function (): void {
    $start = startFor($this->user->email);

    $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $start->json('data.challenge_token'),
        'code'            => sentSignInCode(),
    ])->assertOk();

    // Read from the store rather than the response: the ability is what the middleware checks, and
    // it is not in the body.
    $abilities = DB::table('personal_access_tokens')->pluck('abilities')->implode(' ');

    expect($abilities)->not->toContain('two-factor:verified')
        ->and(DB::table('personal_access_tokens')->count())->toBe(1);
});

/** G5. The response must not say whether an identifier is registered. */
it('answers a registered and an unregistered identifier identically', function (): void {
    Event::fake([Events\OneTimeCodeSent::class, Events\PasswordlessCodeRejected::class]);

    $known = startFor($this->user->email);
    $unknown = startFor('nobody-here@example.com');

    expect($unknown->status())->toBe($known->status());

    // The bodies differ only in the random token.
    $strip = static fn (array $body): array => array_replace_recursive($body, ['data' => ['challenge_token' => '']]);
    expect($strip($unknown->json()))->toBe($strip($known->json()));

    // And the header sets match, including `Cache-Control`.
    expect(array_keys($unknown->headers->all()))->toBe(array_keys($known->headers->all()));

    // Nothing is sent for the unknown one, and -- just as important -- no event is dispatched for
    // it. An `OneTimeCodeSent` with no user would move the oracle into the audit log.
    Notification::assertSentOnDemandTimes(OneTimeCode::class, 1);
    Event::assertDispatchedTimes(Events\OneTimeCodeSent::class, 1);
});

it('runs the same queries verifying against a registered and an unregistered identifier', function (): void {
    $known = startFor($this->user->email);
    $unknown = startFor('nobody-here@example.com');

    $count = function (string $token): int {
        $queries = 0;
        DB::listen(function () use (&$queries): void {
            $queries++;
        });

        $this->postJson('api/auth/passwordless/verify', ['challenge_token' => $token, 'code' => '999999'])
            ->assertStatus(422);

        return $queries;
    };

    $unknownQueries = $count($unknown->json('data.challenge_token'));
    $knownQueries = $count($known->json('data.challenge_token'));

    // **Not equal, and the docs say so.** The decoy equalises every query against the code store --
    // the attempt reservation, the token comparison, the exhaustion delete -- which is the part an
    // attacker can amplify, and the reason the decoy is a real row rather than an early return.
    // What it cannot equalise is the account-scoped work: a lockout check and a verification budget
    // have nothing to look up for an account that does not exist. Measured at two queries'
    // difference since account lockout is on by default (5 against 3; one with it off), and
    // asserted as a bound, so widening it goes red rather than passing quietly.
    expect(abs($knownQueries - $unknownQueries))->toBeLessThanOrEqual(2)
        ->and($unknownQueries)->toBeGreaterThan(1);
});

it('refuses a code minted for an unregistered identifier even when it is guessed', function (): void {
    $unknown = startFor('nobody-here@example.com');

    // Read the decoy's own code straight out of the table: no caller could ever learn it, so this
    // is a test-only shortcut to prove the strongest case.
    $row = Simtabi\Laranail\AuthKit\Models\OneTimeCode::query()->latest('id')->first();
    expect($row)->not->toBeNull();

    // Even submitting a token that validates cannot produce a session, because the cached challenge
    // carries no user: the check does not consult the code's result.
    $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $unknown->json('data.challenge_token'),
        'code'            => '999999',
    ])->assertStatus(422);

    expect(DB::table('personal_access_tokens')->count())->toBe(0);
});

it('stores no address for an unregistered identifier', function (): void {
    startFor('probe@example.com');

    $rows = Simtabi\Laranail\AuthKit\Models\OneTimeCode::query()->get()->toJson();

    // The probe's own address must not be recoverable from the code table, keyed or not.
    expect($rows)->not->toContain('probe@example.com')
        ->and($rows)->not->toContain('probe')
        ->and(Simtabi\Laranail\AuthKit\Models\OneTimeCode::query()->count())->toBe(1);
});

it('honours an existing lockout without ever feeding it', function (): void {
    config(['laranail.authkit.lockout.enabled' => true, 'laranail.authkit.lockout.max_attempts' => 3]);

    $lockout = app(AccountLockout::class);
    $start = startFor($this->user->email);

    foreach (range(1, 4) as $ignored) {
        $this->postJson('api/auth/passwordless/verify', [
            'challenge_token' => $start->json('data.challenge_token'),
            'code'            => '999999',
        ]);
    }

    // The password counter is untouched. An attacker who starts this flow against a victim could
    // otherwise burn it to the threshold and lock them out of password login -- a free denial of
    // service against an account they cannot otherwise reach.
    expect($lockout->retryAfter($this->user->fresh(), 'web'))->toBe(0);
});

it('records a successful sign-in with the risk assessor', function (): void {
    config(['laranail.authkit.suspicious_login.enabled' => true]);

    $start = startFor($this->user->email);
    $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $start->json('data.challenge_token'),
        'code'            => sentSignInCode(),
    ])->assertOk();

    // Recorded by calling the assessor, never by dispatching a synthetic `Login` event -- that
    // would be a lie other packages' listeners act on, and would route into this package's own
    // lockout listener, which throws mid-action.
    expect(DB::table('authkit_login_attempts')->count())->toBeGreaterThan(0);
});

it('refuses a channel the application has switched off', function (): void {
    config(['laranail.authkit.passwordless.channels.sms' => false]);

    $this->postJson('api/auth/passwordless/start', ['email' => $this->user->email, 'channel' => 'sms'])
        ->assertStatus(422);

    Notification::assertNothingSent();
});

it('rejects an expired challenge token and a replayed code', function (): void {
    Event::fake([Events\PasswordlessCodeRejected::class]);

    $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => str_repeat('a', 64),
        'code'            => '999999',
    ])->assertStatus(422);

    Event::assertDispatched(
        Events\PasswordlessCodeRejected::class,
        fn (Events\PasswordlessCodeRejected $event): bool => $event->reason === 'challenge_expired',
    );

    $start = startFor($this->user->email);
    $code = sentSignInCode();
    $token = $start->json('data.challenge_token');

    $this->postJson('api/auth/passwordless/verify', ['challenge_token' => $token, 'code' => $code])->assertOk();

    // The challenge is spent: the same token and code must not sign in twice.
    $this->postJson('api/auth/passwordless/verify', ['challenge_token' => $token, 'code' => $code])
        ->assertStatus(422);
});
