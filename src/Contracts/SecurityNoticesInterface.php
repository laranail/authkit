<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Database\Eloquent\Model;
use Simtabi\Laranail\AuthKit\Enums\SecurityChange;

/**
 * The seam in front of `Services\SecurityNotices`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(SecurityNoticesInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface SecurityNoticesInterface
{
    public function send(object $notifiable, SecurityChange $change): void;

    /** The account an authkit event names, or null when it is not an Eloquent model or is gone. */
    public function account(string $userType, string $userId): ?Model;
}
