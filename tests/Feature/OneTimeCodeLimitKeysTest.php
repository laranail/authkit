<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Facades\Cache;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeLimits;

/**
 * The names authkit's budgets are stored and registered under are public in effect: an application
 * clears them by key, and a deploy that renames one starts every account with a fresh budget.
 * They stay authkit's own while `laranail/otp` keeps its own, differently shaped, limits.
 */
it('stores the budgets under their documented cache keys', function (): void {
    $user = User::factory()->create();
    $purpose = OneTimeCodePurpose::TwoFactorChallenge;
    $account = app(AccountKey::class)->for($user, (string) config('laranail.authkit.guard', 'web'));
    $limits = app(OneTimeCodeLimits::class);

    $limits->recordSend($user, $purpose);
    $limits->recordVerifyFailure($user);

    expect(Cache::has('authkit:one-time-code:send-cooldown:' . $purpose->value . ':' . $account))->toBeTrue()
        ->and(Cache::has('authkit:one-time-code:send-daily:' . $purpose->value . ':' . $account))->toBeTrue()
        ->and(Cache::has('authkit:one-time-code:verify:' . $account))->toBeTrue()
        ->and(strlen($account))->toBeGreaterThan(8);
});

it('registers the send limiter under the scoped and the deprecated name', function (): void {
    $limiter = app(RateLimiter::class);

    expect($limiter->limiter('laranail-authkit-one-time-code-send'))->not->toBeNull()
        ->and($limiter->limiter('authkit-one-time-code-send'))->not->toBeNull();
});
