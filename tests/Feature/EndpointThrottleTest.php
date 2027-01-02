<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Illuminate\Cache\RateLimiting\Limit;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/** A wrong-password sign-in from one address, which the route throttle counts before the action. */
function failSignIn(TestCase $test, string $email, string $ip = '203.0.113.7'): TestResponse
{
    return $test->withServerVariables(['REMOTE_ADDR' => $ip])
        ->postJson('/api/auth/login', ['email' => $email, 'password' => TestCredentials::password('wrong')]);
}

beforeEach(function (): void {
    expect(TestCredentials::password('wrong'))->not->toBe(TestCredentials::password());
    $this->user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);
});

it('applies the budget configured for an endpoint', function (): void {
    config(['laranail.authkit.throttles.login.max_attempts' => 2]);

    failSignIn($this, $this->user->email)->assertStatus(422);
    failSignIn($this, $this->user->email)->assertStatus(422);
    failSignIn($this, $this->user->email)->assertStatus(429)->assertHeader('Retry-After');
});

it('keeps a separate counter per endpoint and per client address', function (): void {
    config(['laranail.authkit.throttles.login.max_attempts' => 1]);

    failSignIn($this, $this->user->email)->assertStatus(422);
    failSignIn($this, $this->user->email)->assertStatus(429);

    // Another address has its own budget on the same endpoint.
    failSignIn($this, $this->user->email, '198.51.100.20')->assertStatus(422);

    // And the spent login budget is not the reset-link endpoint's.
    $reset = $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.7'])
        ->postJson('/api/auth/forgot-password', ['email' => $this->user->email]);
    expect($reset->status())->not->toBe(429);
})->skip(fn (): bool => ! AuthKit::hasFeature('reset-passwords'), 'reset-passwords is off');

it('lets an application replace a limiter by registering its name', function (): void {
    app(RateLimiter::class)->for('laranail-authkit-login', fn (Request $request) => Limit::perMinute(1)->by($request->ip()));

    failSignIn($this, $this->user->email)->assertStatus(422);
    failSignIn($this, $this->user->email)->assertStatus(429);
});

it('still honours an application that replaced a limiter under its old name', function (string $old, string $new): void {
    $limiter = app(RateLimiter::class);
    $request = Request::create('/');
    $shipped = $limiter->limiter($new)($request);

    // The old name is still registered, so code that reads it keeps working.
    expect($limiter->limiter($old))->not->toBeNull();

    $replacement = Limit::perMinute(1)->by('replaced');
    $limiter->for($old, fn (): Limit => $replacement);

    expect($limiter->limiter($new)($request))->toBe($replacement)
        ->and($shipped)->not->toBe($replacement);
})->with([
    ['authkit-two-factor-challenge', 'laranail-authkit-two-factor-challenge'],
    ['authkit-passwordless', 'laranail-authkit-passwordless'],
    ['authkit-one-time-code-send', 'laranail-authkit-one-time-code-send'],
]);
