<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/**
 * API sign-ins feed risk scoring the way browser sign-ins do.
 *
 * The browser records through `Illuminate\Auth\Events\Login` and `Failed`. The API mints a token
 * without logging a guard in, so neither event fires, and until this was fixed only sign-in by
 * code recorded anything -- while `docs/feature-scope.md` promised every successful sign-in. A
 * sign-in counts once it completes: the token issued after the password alone, or after the
 * second factor. A password that passes but still owes a factor has not signed anyone in.
 */
trait ApiSignInRiskEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.suspicious_login.enabled', true);
        $app['config']->set('laranail.authkit.passwordless.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.enabled', true);
        $app['config']->set('laranail.authkit.two_factor.methods.email', true);
    }
}

uses(ApiSignInRiskEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();

    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => bcrypt($this->password)]);
});

/** @return list<array<string, mixed>> */
function signInRiskRows(): array
{
    return DB::table('authkit_login_attempts')->orderBy('id')->get()->map(fn ($r) => (array) $r)->all();
}

/** The newest one-time code sent, whichever purpose it was for. */
function signInRiskNewestCode(): string
{
    $captured = null;
    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$captured): bool {
        $captured = $notification->code;

        return true;
    });

    return (string) $captured;
}

function signInRiskConfirmEmailFactor(User $user): void
{
    $user->forceFill([
        'two_factor_method'       => TwoFactorMethod::EMAIL->value,
        'two_factor_confirmed_at' => now(),
    ])->save();
}

it('records an API password sign-in that issues a token', function (): void {
    $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password])
        ->assertOk();

    $rows = signInRiskRows();

    expect($rows)->toHaveCount(1)
        ->and((bool) $rows[0]['successful'])->toBeTrue()
        ->and($rows[0]['guard'])->toBe('web');
});

it('records a wrong password against a known account as one failure', function (): void {
    $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => TestCredentials::password('other')])
        ->assertStatus(422);

    $rows = signInRiskRows();

    expect($rows)->toHaveCount(1)
        ->and((bool) $rows[0]['successful'])->toBeFalse();
});

it('records nothing for an identifier that matches no account', function (): void {
    $this->postJson('api/auth/login', ['email' => 'nobody@example.com', 'password' => $this->password])
        ->assertStatus(422);

    expect(signInRiskRows())->toBe([]);
});

it('records a two-factor sign-in once, when the challenge completes', function (): void {
    signInRiskConfirmEmailFactor($this->user);

    $login = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password]);
    $login->assertStatus(202);

    // The password passed, but nobody is signed in yet.
    expect(signInRiskRows())->toBe([]);

    $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $login->json('data.challenge_token'),
        'code'            => signInRiskNewestCode(),
    ])->assertOk();

    $rows = signInRiskRows();

    expect($rows)->toHaveCount(1)
        ->and((bool) $rows[0]['successful'])->toBeTrue();
});

it('records sign-in by code once, after its second factor, not before', function (): void {
    signInRiskConfirmEmailFactor($this->user);

    $start = $this->postJson('api/auth/passwordless/start', ['email' => $this->user->email, 'channel' => 'email']);
    $verify = $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $start->json('data.challenge_token'),
        'code'            => signInRiskNewestCode(),
    ]);
    $verify->assertStatus(202);

    // Recorded here before the fix, so a sign-in that never finished its factor counted as one.
    expect(signInRiskRows())->toBe([]);

    $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $verify->json('data.challenge_token'),
        'code'            => signInRiskNewestCode(),
    ])->assertOk();

    expect(signInRiskRows())->toHaveCount(1);
});

it('still records sign-in by code with no factor, once', function (): void {
    $start = $this->postJson('api/auth/passwordless/start', ['email' => $this->user->email, 'channel' => 'email']);

    $this->postJson('api/auth/passwordless/verify', [
        'challenge_token' => $start->json('data.challenge_token'),
        'code'            => signInRiskNewestCode(),
    ])->assertOk();

    $rows = signInRiskRows();

    expect($rows)->toHaveCount(1)
        ->and((bool) $rows[0]['successful'])->toBeTrue();
});
