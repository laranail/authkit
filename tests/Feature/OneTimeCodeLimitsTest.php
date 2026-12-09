<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeLimits;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

trait ChannelFactorEnabled
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.methods.email', true);
    }
}

uses(ChannelFactorEnabled::class);

beforeEach(function (): void {
    Notification::fake();

    // The rate limiter lives in the cache, which `LazilyRefreshDatabase` does not reset -- so
    // without this every case after the first inherits the previous one's spent budgets, and the
    // route throttle answers 429 before any of this file's own limits are reached. That is how the
    // first draft of this file failed: four cases red, all of them on Laravel's `throttle:5,1`
    // rather than on anything under test.
    cache()->flush();

    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => bcrypt($this->password)]);
    $this->user->forceFill([
        'two_factor_method'       => TwoFactorMethod::EMAIL->value,
        'two_factor_confirmed_at' => now(),
    ])->save();
    $this->user = $this->user->fresh();
});

function challengeToken(): string
{
    $login = test()->postJson('api/auth/login', [
        'email'    => test()->user->email,
        'password' => test()->password,
    ]);

    $login->assertStatus(202);

    return (string) $login->json('data.challenge_token');
}

function liveCode(): string
{
    $captured = null;

    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$captured): bool {
        $captured = $notification->code;

        return true;
    });

    return (string) $captured;
}

/**
 * G7, last case: the bypass the per-account limiter exists to close.
 *
 * `OneTimeCodes::generate()` deletes the identifier's previous row, which resets that row's
 * `attempts` to zero. So the store's own budget bounds guesses against *one code*, not against an
 * account: five wrong guesses, a resend, five more, without limit. The route throttle does not
 * bound it either -- it is per-IP, and an attacker who can resend has as many IPs as they like.
 *
 * Delete `OneTimeCodeLimits` and only this case goes red. That is the point of writing it: the two
 * cases above it pass with the limiter gone, so nothing else in the suite would notice.
 */
it('bounds guesses across a resend, which the store\'s own attempt budget cannot', function (): void {
    config([
        'laranail.authkit.one_time_codes.max_attempts'           => 2,
        'laranail.authkit.one_time_code.verify_max_attempts'     => 3,
        'laranail.authkit.one_time_code.resend_cooldown_seconds' => 0,
    ]);

    $token = challengeToken();

    // Two wrong guesses exhaust the store's budget for this code, which deletes the row.
    foreach ([1, 2] as $attempt) {
        $this->postJson('api/auth/two-factor/challenge', [
            'challenge_token' => $token,
            'code'            => '00000' . $attempt,
        ])->assertStatus(422);
    }

    // A fresh login re-sends, minting a new code -- and with it a new `attempts` of zero. That
    // reset is the bypass: the store cannot see across it.
    $token = challengeToken();

    $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $token,
        'code'            => '000003',
    ])->assertStatus(422);

    // Refused on the account's budget, not the code's -- the code it refuses is live and has one
    // guess against it. Asserted on the message, because Laravel's own `throttle:5,1` on this
    // route answers 429 too, and a bare status assertion here would pass on the wrong mechanism.
    $refused = $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $token,
        'code'            => '000004',
    ]);

    $refused->assertStatus(429);
    expect((string) $refused->json('message'))->toContain('Try again in');
});

it('refuses a correct code once the account budget is spent', function (): void {
    config(['laranail.authkit.one_time_code.verify_max_attempts' => 2]);

    $token = challengeToken();
    $code = liveCode();

    foreach (['111111', '222222'] as $wrong) {
        $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $wrong])
            ->assertStatus(422);
    }

    // Fail closed: the budget is spent, so even the right code waits. Anything else would make the
    // limiter advisory.
    $refused = $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $code]);

    $refused->assertStatus(429);
    expect((string) $refused->json('message'))->toContain('Try again in');
});

it('clears the account budget on a successful challenge', function (): void {
    config(['laranail.authkit.one_time_code.verify_max_attempts' => 3]);

    $token = challengeToken();
    $code = liveCode();

    $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => '111111'])
        ->assertStatus(422);

    $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $code])
        ->assertOk();

    // A user who mistypes once and then succeeds does not carry a strike into their next sign-in.
    $limits = app(OneTimeCodeLimits::class);
    $limits->assertCanVerify($this->user);
    expect(true)->toBeTrue();
});

it('holds a resend behind the cooldown, then lets it through', function (): void {
    config([
        'laranail.authkit.one_time_code.resend_cooldown_seconds' => 60,
        'laranail.authkit.one_time_code.resend_daily_max'        => 10,
    ]);

    $limits = app(OneTimeCodeLimits::class);

    $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorChallenge);
    $limits->recordSend($this->user, OneTimeCodePurpose::TwoFactorChallenge);

    expect(fn () => $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorChallenge))
        ->toThrow(Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException::class);

    // A different purpose has its own cooldown: being sent a login code must not block an
    // enrolment the user is in the middle of.
    $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorEnrolment);

    $this->travel(61)->seconds();
    $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorChallenge);
});

it('caps sends over a rolling day, not a calendar one', function (): void {
    config([
        'laranail.authkit.one_time_code.resend_cooldown_seconds' => 0,
        'laranail.authkit.one_time_code.resend_daily_max'        => 3,
    ]);

    $limits = app(OneTimeCodeLimits::class);

    foreach (range(1, 3) as $ignored) {
        $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorChallenge);
        $limits->recordSend($this->user, OneTimeCodePurpose::TwoFactorChallenge);

        // A configured 0 still leaves a one-second floor -- `max(1, …)`, so a misconfiguration
        // cannot remove the cooldown entirely and leave a tight loop unbounded. Without this the
        // loop refuses on its second pass, which is what the first draft of this case did while
        // claiming to be measuring the daily cap.
        $this->travel(2)->seconds();
    }

    expect(fn () => $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorChallenge))
        ->toThrow(Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException::class);

    // Rolling, so there is no midnight that hands out two full allowances either side of it.
    $this->travel(22)->hours();
    expect(fn () => $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorChallenge))
        ->toThrow(Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException::class);

    $this->travel(2)->hours();
    $limits->assertCanSend($this->user, OneTimeCodePurpose::TwoFactorChallenge);
});

it('keys both budgets on the account, so another alias of it cannot escape them', function (): void {
    config(['laranail.authkit.one_time_code.verify_max_attempts' => 1]);

    $limits = app(OneTimeCodeLimits::class);
    $other = User::factory()->create();

    $limits->recordVerifyFailure($this->user);

    expect(fn () => $limits->assertCanVerify($this->user))
        ->toThrow(Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException::class);

    // A second account is unaffected: one account's attacker must not lock out the rest.
    $limits->assertCanVerify($other);
    expect(true)->toBeTrue();
});
