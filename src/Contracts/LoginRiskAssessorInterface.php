<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\LoginRiskAssessment;

/**
 * The seam in front of `Services\LoginRiskAssessor`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(LoginRiskAssessorInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface LoginRiskAssessorInterface
{
    public function enabled(): bool;

    /**
     * Record a sign-in and, when it succeeded, score it.
     *
     * A failed attempt is counted and nothing more: `Illuminate\Auth\Events\Failed` carries the
     * submitted credentials, and none of that payload reaches this method or the table.
     */
    public function record(Authenticatable $user, string $guard, ?string $ip, ?string $userAgent, bool $successful): ?LoginRiskAssessment;

    /** Remove retained attempts after account deletion, as lockout drops its counter. */
    public function forget(Authenticatable $user, string $guard): void;

    /**
     * Drop attempts past the retention window. Call it from the application's scheduler: a
     * package owns no schedule, and retention is the application's obligation to honour.
     */
    public function prune(?int $days = null): int;
}
