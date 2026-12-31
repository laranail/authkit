<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use PragmaRX\Google2FA\Google2FA;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Events\AccountLocked;
use Simtabi\Laranail\AuthKit\Services\AccountLockout;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeLimits;
use Simtabi\Laranail\AuthKit\Services\TwoFactorChallenges;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

trait TwoFactorLockoutEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
    }
}

uses(TwoFactorLockoutEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();
});

/**
 * @return array{User, string, array<int, string>, string}
 */
function twoFactorLockoutAccount(): array
{
    $password = TestCredentials::password();
    $user = User::factory()->create(['password' => bcrypt($password)]);
    $twoFactor = app(TwoFactorAuthentication::class);
    $setup = $twoFactor->beginTotp($user);
    $codes = $twoFactor->confirm($user, (new Google2FA)->getCurrentOtp($setup['secret']));

    expect($codes)->toBeArray();

    cache()->flush();

    return [$user->fresh(), $setup['secret'], $codes, $password];
}

function twoFactorLockoutChallenge(User $user, string $password): string
{
    $login = test()->postJson('api/auth/login', [
        'email'    => $user->email,
        'password' => $password,
    ]);

    $login->assertStatus(202);

    return (string) $login->json('data.challenge_token');
}

function badTwoFactorCode(string $kind, string $secret): string
{
    if ($kind === 'recovery') {
        return 'WRONG-CODE-0000-00000';
    }

    $current = (new Google2FA)->getCurrentOtp($secret);

    return $current === '000000' ? '000001' : '000000';
}

it('counts repeated bad second-factor codes toward account lockout across addresses', function (string $kind): void {
    config([
        'laranail.authkit.lockout.enabled'                   => true,
        'laranail.authkit.lockout.max_attempts'              => 3,
        'laranail.authkit.lockout.duration_minutes'          => null,
        'laranail.authkit.two_factor.challenge_max_attempts' => 10,
    ]);

    // Before the two-factor service is resolved: it is a singleton and holds the event dispatcher
    // it was built with.
    Event::fake([AccountLocked::class]);

    [$user, $secret, , $password] = twoFactorLockoutAccount();
    $token = twoFactorLockoutChallenge($user, $password);
    $wrong = badTwoFactorCode($kind, $secret);
    $lockout = app(AccountLockout::class);

    foreach ([1, 2] as $attempt) {
        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.' . $attempt])
            ->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $wrong])
            ->assertStatus(422);
    }

    expect($lockout->retryAfter($user, 'web'))->toBe(0);

    // The third failure from another address reaches the lockout threshold; the route throttle is
    // per address and does not prevent this, because the counter is keyed on the account.
    $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.3'])
        ->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $wrong])
        ->assertStatus(429);

    expect($lockout->retryAfter($user->fresh(), 'web'))->toBe(AccountLockout::UNTIL_RESET)
        ->and($lockout->retryAfter($user->fresh(), 'web'))->toBeGreaterThan(0);
    Event::assertDispatchedTimes(AccountLocked::class, 1);

    // The locked account refuses the same challenge and a fresh password login from other addresses.
    $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.4'])
        ->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $wrong])
        ->assertStatus(429);

    $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.5'])
        ->postJson('api/auth/login', ['email' => $user->email, 'password' => $password])
        ->assertStatus(429)
        ->assertJsonPath('status', 'locked');

    expect($user->tokens()->count())->toBe(0);
})->with(['totp', 'recovery']);

it('invalidates a challenge once its configured attempt limit is reached', function (): void {
    config([
        'laranail.authkit.two_factor.challenge_max_attempts' => 2,
        'laranail.authkit.one_time_code.verify_max_attempts' => 10,
    ]);

    [$user, $secret, $codes, $password] = twoFactorLockoutAccount();
    $token = twoFactorLockoutChallenge($user, $password);
    $wrong = badTwoFactorCode('totp', $secret);

    foreach ([1, 2] as $ignored) {
        $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $wrong])
            ->assertStatus(422);
    }

    // The token is gone from the cache after the cap is reached, so a later correct code cannot
    // revive it -- and the account was not locked, proving the per-challenge cap did the refusing.
    expect(cache()->has(TwoFactorChallenges::keyFor($token)))->toBeFalse();

    $refused = $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $token,
        'code'            => $codes[0],
    ]);

    $refused->assertStatus(422)->assertJsonValidationErrors('code');
    expect($refused->json('errors.code.0'))->toBe(__('laranail/authkit::messages.challenge_expired'))
        ->and($user->tokens()->count())->toBe(0)
        ->and(app(AccountLockout::class)->retryAfter($user->fresh(), 'web'))->toBe(0);
});

it('clears accumulated second-factor failures after a successful verification', function (): void {
    config([
        'laranail.authkit.lockout.max_attempts'              => 5,
        'laranail.authkit.two_factor.challenge_max_attempts' => 5,
    ]);

    [$user, $secret, $codes, $password] = twoFactorLockoutAccount();
    $token = twoFactorLockoutChallenge($user, $password);
    $wrong = badTwoFactorCode('totp', $secret);

    foreach ([1, 2] as $ignored) {
        $this->postJson('api/auth/two-factor/challenge', ['challenge_token' => $token, 'code' => $wrong])
            ->assertStatus(422);
    }

    $lockout = app(AccountLockout::class);
    $accountKey = $lockout->keyFor($user, 'web');

    expect((int) DB::table('authkit_account_lockouts')->where('account_key', $accountKey)->value('failed_attempts'))->toBe(2);

    $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $token,
        'code'            => $codes[0],
    ])->assertOk()->assertJsonPath('status', 'success');

    expect($lockout->retryAfter($user->fresh(), 'web'))->toBe(0)
        ->and((int) DB::table('authkit_account_lockouts')->where('account_key', $accountKey)->value('failed_attempts'))->toBe(0);

    // The account verification budget is cleared too, on the same success.
    app(OneTimeCodeLimits::class)->assertCanVerify($user);
});

it('records failed proofs at the shared service seam used by browser and API challenges', function (): void {
    config([
        'laranail.authkit.lockout.enabled'      => true,
        'laranail.authkit.lockout.max_attempts' => 3,
    ]);

    [$user, $secret, $codes] = twoFactorLockoutAccount();
    $twoFactor = app(TwoFactorAuthentication::class);
    $lockout = app(AccountLockout::class);
    $wrong = badTwoFactorCode('totp', $secret);

    expect($twoFactor->verifyChallenge($user, $wrong))->toBeFalse()
        ->and($twoFactor->verifyChallenge($user, $wrong))->toBeFalse()
        ->and($lockout->retryAfter($user, 'web'))->toBe(0);

    expect($twoFactor->verifyChallenge($user, $wrong))->toBeFalse()
        ->and($lockout->retryAfter($user->fresh(), 'web'))->toBe(AccountLockout::UNTIL_RESET);

    expect(fn () => $twoFactor->verifyChallenge($user->fresh(), $codes[0]))
        ->toThrow(TooManyRequestsHttpException::class);
});

it('does not clear second-factor failures when the password is entered again', function (): void {
    config([
        'laranail.authkit.lockout.enabled'          => true,
        'laranail.authkit.lockout.max_attempts'     => 3,
        'laranail.authkit.lockout.duration_minutes' => null,
    ]);

    [$user, $secret, , $password] = twoFactorLockoutAccount();

    // One wrong code per fresh sign-in: the pattern that reset the count before every guess.
    foreach ([422, 422, 429] as $status) {
        $this->postJson('api/auth/two-factor/challenge', [
            'challenge_token' => twoFactorLockoutChallenge($user, $password),
            'code'            => badTwoFactorCode('totp', $secret),
        ])->assertStatus($status);
    }

    expect(app(AccountLockout::class)->retryAfter($user, 'web'))->toBeGreaterThan(0);
});
