<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use NoDiscard;

/**
 * The seam in front of `Services\Turnstile`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(TurnstileInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface TurnstileInterface
{
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function validate(string $token): bool;
}
