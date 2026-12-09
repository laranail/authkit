<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Route;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractAttemptEmailPasswordLoginController;

/**
 * Every throttled 429 carries `Retry-After` and `Cache-Control: no-store`.
 *
 * `lockedResponse()` has set both since it was written. The throttled paths set neither, in all
 * three places they exist: the parent's JSON branch, the parent's `abort()` branch, and the copy
 * `Api\LoginController` carried. They now read one `throttledResponse()` on the parent, so there is
 * a single place for the headers to be set or lost.
 *
 * `Cache-Control: no-store` is the half with normative force: RFC 6585 section 4 says a 429
 * "MUST NOT be stored by a cache". `Retry-After` is a MAY there, and is set for consistency with
 * the locked 429 and because a client cannot otherwise know when to retry -- Laravel's own
 * `ThrottleRequests` sets it from the same `RateLimiter::availableIn()` call that produced
 * `AuthResult::retryAfterSeconds`.
 *
 * The probe is a bare subclass, which is the consumer case that matters: it does not override
 * `store()`, so it reaches the parent's dispatch rather than the API controller's.
 */
final class ThrottleProbeController extends AbstractAttemptEmailPasswordLoginController {}

trait ThrottleHeadersEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        // One attempt, so the second request is throttled rather than merely failed.
        $app['config']->set('laranail.authkit.rate_limit.max_attempts', 1);
        // Off, so the status is Throttled and not Locked -- they are different responses.
        $app['config']->set('laranail.authkit.lockout.enabled', false);
    }
}

uses(ThrottleHeadersEnvironment::class);

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => TestCredentials::password('throttle')]);
    Route::post('/throttle-probe', [ThrottleProbeController::class, 'store'])->middleware('web');
});

function exhaust(string $path, array $extra = []): array
{
    $body = ['email' => 'absent@example.test', 'password' => TestCredentials::password('wrong')];

    return [$extra['json'] ?? true
        ? test()->postJson($path, $body)
        : test()->post($path, $body), $body];
}

it('carries both headers on the API login throttle', function (): void {
    [$first] = exhaust('api/auth/login');
    expect($first->status())->toBe(422);

    [$second] = exhaust('api/auth/login');

    $second->assertStatus(429)->assertJsonPath('status', 'throttled');

    expect($second->headers->get('Cache-Control'))->toContain('no-store')
        ->and($second->headers->get('Retry-After'))->not->toBeNull()
        // Pinned to the same source as the body, so the two cannot disagree.
        ->and((int) $second->headers->get('Retry-After'))
        ->toBe($second->json('data.retry_after'));
});

it('carries both headers for a subclass that does not override store', function (): void {
    exhaust('/throttle-probe');
    [$second] = exhaust('/throttle-probe');

    $second->assertStatus(429)->assertJsonPath('status', 'throttled');

    expect($second->headers->get('Cache-Control'))->toContain('no-store')
        ->and((int) $second->headers->get('Retry-After'))
        ->toBe($second->json('data.retry_after'));
});

it('carries Retry-After on the non-JSON throttle, as the locked abort already did', function (): void {
    exhaust('/throttle-probe', ['json' => false]);
    [$second] = exhaust('/throttle-probe', ['json' => false]);

    $second->assertStatus(429);

    expect($second->headers->get('Retry-After'))->not->toBeNull()
        ->and((int) $second->headers->get('Retry-After'))->toBeGreaterThanOrEqual(0);
});
