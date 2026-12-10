<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/**
 * The ways a new account can come into being, so one policy can answer for each.
 *
 * A sign-in by emailed code is not among them: it never creates an account.
 */
enum RegistrationPath: string
{
    /** The registration form or `POST /register`, through Fortify's `CreatesNewUsers`. */
    case Password = 'password';

    /** A first sign-in with an identity provider, through authkit-social-login. */
    case Provider = 'provider';
}
