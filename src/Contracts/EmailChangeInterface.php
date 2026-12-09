<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Database\Eloquent\Model;

/**
 * The seam in front of `Services\EmailChange`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(EmailChangeInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface EmailChangeInterface
{
    /** Keep the active address unchanged until the new address proves ownership. */
    public function request(Model $user, string $email): void;

    /** @return array{email: string, expires_at: int}|null */
    public function pending(Model $user): ?array;

    public function confirm(Model $user, string $proof): void;

    public function cancel(Model $user): void;
}
