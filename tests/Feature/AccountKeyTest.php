<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Auth\GenericUser;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Services\AccountLockout;

class AccountKeyOtherTableUser extends User
{
    protected $table = 'deletion_test_users';
}

it('answers what AccountLockout::keyFor answered, for every caller it still has', function (): void {
    $user = User::factory()->create();

    // The extraction is a forward, not a reimplementation: a key already written to the lockout
    // or login-risk table must still match, or both features silently lose their history.
    expect(app(AccountLockout::class)->keyFor($user, 'web'))
        ->toBe(app(AccountKey::class)->for($user, 'web'));
});

it('distinguishes the same id in two tables', function (): void {
    $key = app(AccountKey::class);
    $user = User::factory()->create();

    $other = new AccountKeyOtherTableUser;
    $other->forceFill(['id' => $user->getKey()]);

    expect($other->getKey())->toBe($user->getKey())
        ->and($key->for($other, 'web'))->not->toBe($key->for($user, 'web'));
});

it('keys a model by its row, so two models over one row agree', function (): void {
    $key = app(AccountKey::class);
    $user = User::factory()->create();

    expect($key->for($user->fresh(), 'web'))->toBe($key->for($user, 'web'));
});

it('keys a non-Eloquent user by its guard provider and class', function (): void {
    $key = app(AccountKey::class);

    // GenericUser, not Foundation\Auth\User: that one extends Eloquent's Model, so it takes the
    // model branch and this case would pass while testing the wrong half. GenericUser is what
    // Laravel's own `database` provider returns.
    $user = new GenericUser(['id' => 5]);

    config(['auth.guards.other' => ['driver' => 'session', 'provider' => 'others']]);

    expect($user)->not->toBeInstanceOf(Illuminate\Database\Eloquent\Model::class)
        ->and($key->for($user, 'web'))->not->toBe($key->for($user, 'other'))
        ->and($key->for($user, 'web'))->toHaveLength(64);
});
