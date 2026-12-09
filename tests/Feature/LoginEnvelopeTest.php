<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Http\Controllers\Api\LoginController;

/**
 * The parent's dispatch seams answer the same envelope as the shipped routes.
 *
 * `Api\LoginController` overrides `store()` and answers all four statuses itself, so `passed()`,
 * `failed()` and `throttled()` are unreachable through the shipped routes. They were therefore
 * free to drift, and they had: `failed()` answered a top-level `message` where the live path
 * answers `data.message`, and `throttled()` answered a top-level `retry_after_seconds` plus a
 * `message` the live path never sent.
 *
 * Both now read from `failedResponse()` / `throttledResponse()`, which `store()` also uses, so the
 * two cannot differ. This file pins that by asserting the seam and the live route agree -- which is
 * the property, where asserting one fixed body would only pin today's shape.
 *
 * Reaching a protected method needs either reflection, which keeps passing after a signature
 * change, or a subclass. This uses a subclass: it is compiled against the real signatures, so a
 * renamed or re-typed seam fails here instead of silently passing.
 */
final class EnvelopeProbe extends LoginController
{
    public function probeFailed(AuthResult $result): array
    {
        return $this->failed(Request::create('/login', 'POST'), $result)->getData(true);
    }

    public function probeThrottled(AuthResult $result): array
    {
        return $this->throttled(Request::create('/login', 'POST'), $result)->getData(true);
    }
}

beforeEach(function (): void {
    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => bcrypt($this->password)]);
});

it('answers the live failed envelope from the dispatch seam', function (): void {
    $live = $this->postJson('api/auth/login', [
        'email'    => $this->user->email,
        'password' => TestCredentials::password('other'),
    ]);

    $seam = app(EnvelopeProbe::class)->probeFailed(AuthResult::failed());

    expect($live->status())->toBe(422)
        ->and($live->json())->toBe($seam)
        // The shape itself, so a change to both at once still has to be deliberate.
        ->and($seam)->toHaveKey('data.message')
        ->and($seam)->not->toHaveKey('message');
});

it('answers the live throttled envelope from the dispatch seam', function (): void {
    $seam = app(EnvelopeProbe::class)->probeThrottled(AuthResult::throttled(retryAfterSeconds: 42));

    expect($seam['status'])->toBe('throttled')
        ->and($seam['data']['retry_after'])->toBe(42)
        // The two keys the old body carried and the live path never did.
        ->and($seam)->not->toHaveKey('retry_after_seconds')
        ->and($seam)->not->toHaveKey('message');
});
