<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Auth\Authenticatable;

/** Whose emailed or texted code was accepted. Nobody is signed in by this alone. */
final readonly class PasswordlessVerification
{
    public function __construct(
        public Authenticatable $user,
        public string $guard,
        public bool $secondFactor,
    ) {}
}
