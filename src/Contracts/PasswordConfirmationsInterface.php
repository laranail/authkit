<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use SensitiveParameter;
use Illuminate\Http\Request;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Proof that the person holding a credential still knows the password, and how recently.
 *
 * A browser keeps that proof in its session, as Laravel's `password.confirm` does. A token client
 * has no session, so the proof is kept against the token itself: confirming with one token says
 * nothing about another.
 */
interface PasswordConfirmationsInterface
{
    /**
     * Check the password and, when it is right, record a fresh confirmation for this credential.
     *
     * A wrong password counts toward account lockout like a failed sign-in, and an account already
     * locked is refused before the password is checked.
     *
     * @return int when the confirmation was recorded, as a Unix timestamp
     */
    public function confirm(Request $request, Authenticatable $user, #[SensitiveParameter] string $password): int;

    /** Check the password, with the same lockout accounting, without recording a confirmation. */
    public function check(Authenticatable $user, #[SensitiveParameter] string $password): void;

    /** Whether this credential confirmed its password within the timeout. */
    public function isFresh(Request $request): bool;

    /** When this credential last confirmed its password, as a Unix timestamp, or null. */
    public function confirmedAt(Request $request): ?int;

    /** How long a confirmation stays fresh. */
    public function timeoutSeconds(): int;
}
