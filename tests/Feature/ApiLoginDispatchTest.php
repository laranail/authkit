<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Simtabi\Laranail\AuthKit\Http\Controllers\Api\LoginController;

/**
 * `LoginController::passed()` is the parent's dispatch seam, and this controller's own `store()`
 * never routes to it -- so nothing exercised it, and an undefined variable inside it once survived a
 * full suite run. It is still reachable by a consumer subclass that does not override `store()`,
 * which is the caller these tests exist for.
 *
 * Its old body minted a token unconditionally. These pin that it cannot do so again.
 *
 * The method is protected, so it is reached through a subclass. That replaced an `@internal`
 * `passedForTest()` seam on the production controller: a subclass is compiled against the real
 * signature, so renaming or re-typing `passed()` fails here, and production code no longer carries
 * a method whose only caller was this file.
 */
final class PassedProbe extends LoginController
{
    public function probePassed(AuthResult $result): JsonResponse
    {
        return $this->passed(Request::create('/login', 'POST'), $result);
    }
}

it('gates a two-factor account at the parent dispatch seam, instead of minting a token', function (): void {
    $user = User::factory()->create();
    $user->forceFill([
        'two_factor_method'       => 'email',
        'two_factor_confirmed_at' => now(),
    ])->save();

    $controller = app(PassedProbe::class);

    // Non-vacuity: the factor must really be enabled, or the assertion below passes for the
    // wrong reason.
    expect(app(\Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication::class)->enabled($user->fresh()))
        ->toBeTrue();

    $response = $controller->probePassed(AuthResult::passed($user->fresh()));

    expect($response)->toBeInstanceOf(JsonResponse::class)
        ->and($response->getStatusCode())->toBe(202);

    $body = $response->getData(true);

    // The same predicate ApiLoginTwoFactorGateTest uses. A bare search for 'token' is wrong here:
    // the 202 body legitimately carries `challenge_token`, so it matches and the test fails on the
    // correct behaviour -- which is what it did first.
    expect($body['status'])->toBe('mfa_required')
        // `json()` is a TestResponse method; calling the controller directly yields a raw
        // JsonResponse, so the decoded body is what gets read.
        ->and($body['data']['token'] ?? null)->toBeNull()
        ->and($body['data']['access_token'] ?? null)->toBeNull()
        ->and(json_encode($body))->not->toContain('plainTextToken')
        ->and($response->headers->get('Cache-Control'))->toContain('no-store');
});

it('issues a token at that seam for an account with no factor', function (): void {
    $user = User::factory()->create();

    expect(app(\Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication::class)->enabled($user))
        ->toBeFalse();

    $response = app(PassedProbe::class)->probePassed(AuthResult::passed($user));

    // The positive half: a seam that only ever refused would satisfy the test above while breaking
    // the consumer subclass it exists for.
    expect($response->getStatusCode())->toBe(200)
        ->and($response->getData(true)['data'])->toHaveKey('token');
});
