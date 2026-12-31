<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Route;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Contracts\TokenContinuityInterface;

/** Shaped like Passport's `AccessToken`: not a model, its row named by `oauth_access_token_id`. */
final class StandInAccessToken
{
    public bool $revoked = false;

    public function __construct(public string $oauth_access_token_id, public DateTimeInterface $created_at) {}

    public function revoke(): bool
    {
        return $this->revoked = true;
    }
}

beforeEach(function (): void {
    Route::middleware(['auth:web', AuthKit::unlockedMiddleware()])
        ->get('/_test/non-model-token', static fn (): string => 'ok');

    $this->user = User::factory()->create();
});

function withStandInToken(StandInAccessToken $token): void
{
    test()->actingAs(test()->user->withAccessToken($token), 'web');
}

it('applies the idle lock to a token that is not a model', function (): void {
    config()->set('laranail.authkit.sessions.idle_lock_minutes', 10);
    withStandInToken(new StandInAccessToken('first', now()->subHour()));

    $this->getJson('/_test/non-model-token')->assertStatus(423);
});

it('ends a token that is not a model once it is past its absolute lifetime', function (): void {
    config()->set('laranail.authkit.sessions.absolute_lifetime_minutes', 60);
    $token = new StandInAccessToken('second', now()->subHours(2));
    withStandInToken($token);

    $this->getJson('/_test/non-model-token')->assertUnauthorized();
    expect($token->revoked)->toBeTrue();
});

it('keeps each such token apart', function (): void {
    config()->set('laranail.authkit.sessions.idle_lock_minutes', 10);
    withStandInToken(new StandInAccessToken('old', now()->subHour()));
    $this->getJson('/_test/non-model-token')->assertStatus(423);

    withStandInToken(new StandInAccessToken('new', now()));
    $this->getJson('/_test/non-model-token')->assertOk();
});

it('carries the lock of a refreshed token on to its successor', function (bool $seenBeforeRefresh): void {
    config()->set('laranail.authkit.sessions.idle_lock_minutes', 10);

    if ($seenBeforeRefresh) {
        withStandInToken(new StandInAccessToken('before', now()->subHour()));
        $this->getJson('/_test/non-model-token')->assertStatus(423);
    }

    app(TokenContinuityInterface::class)->continueToken($this->user, 'before', 'after', now()->subHour());
    withStandInToken(new StandInAccessToken('after', now()));

    $this->getJson('/_test/non-model-token')->assertStatus(423);
})->with([true, false]);
