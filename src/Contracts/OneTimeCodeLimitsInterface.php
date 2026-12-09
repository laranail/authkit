<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;

/**
 * The seam in front of `Services\OneTimeCodeLimits`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(OneTimeCodeLimitsInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface OneTimeCodeLimitsInterface
{
    /** Throws with the seconds remaining, so a caller can answer 429 with `retry_after`. */
    public function assertCanSend(Authenticatable $user, OneTimeCodePurpose $purpose): void;

    public function recordSend(Authenticatable $user, OneTimeCodePurpose $purpose): void;

    public function assertCanVerify(Authenticatable $user): void;

    /** Only a failure is counted: a correct code consumes the budget's reason to exist. */
    public function recordVerifyFailure(Authenticatable $user): void;

    public function clearVerifyFailures(Authenticatable $user): void;
}
