<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Turns an account into the `data.user` every API response carries.
 *
 * One seam for all of them -- registration, login, the two-factor challenge, sign-in by code and
 * `GET /user` -- so an application that binds its own shape gets it everywhere, and no endpoint
 * can drift into serialising the model on its own.
 */
interface UserPresenterInterface
{
    /** @return array<string, mixed> */
    public function present(Authenticatable $user): array;
}
