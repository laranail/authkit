<?php

declare(strict_types=1);

namespace Workbench\App\Models;

use Illuminate\Contracts\Auth\MustVerifyEmail;

/**
 * The same `users` row as `User`, for an application that verifies addresses.
 *
 * Laravel's own `User` already carries the `MustVerifyEmail` trait; implementing the contract is
 * how an application says it requires verification, and it is the one signal the claim and the
 * enrolment checks read. Tests that need that application point `auth.providers.users.model` here.
 */
class VerifyingUser extends User implements MustVerifyEmail
{
    protected $table = 'users';
}
