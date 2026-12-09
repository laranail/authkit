<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * The seam in front of `Services\TwoFactorChallenges`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(TwoFactorChallengesInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface TwoFactorChallengesInterface
{
    /** @return array{challenge_token: string, expires_in: int} */
    public function issue(Authenticatable $user, string $guard): array;
}
