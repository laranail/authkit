<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use RuntimeException;
use SensitiveParameter;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * The one place authkit decides which form of a password it hashes and checks.
 *
 * With `passwords.normalize_unicode` off, which is the default, every method answers as Laravel
 * does today: the password is hashed and checked exactly as received. With it on, a password is
 * hashed in Unicode NFKC form, and a check tries that form first and the password as received
 * second, so a hash written before the option was turned on still verifies.
 */
interface PasswordNormalizerInterface
{
    /** Whether `passwords.normalize_unicode` is on. */
    public function enabled(): bool;

    /**
     * The form of $password that authkit hashes: NFKC when the option is on, unchanged when off.
     *
     * @throws RuntimeException when the option is on and the intl extension is not loaded
     */
    public function normalize(#[SensitiveParameter] string $password): string;

    /**
     * The form of $password that $hash was made from -- normalised first, then as received -- or
     * null when neither matches. Checked with the application's own hasher.
     */
    public function matchingForm(#[SensitiveParameter] string $password, ?string $hash): ?string;

    /**
     * As matchingForm(), asked through $provider, for code that checks a password the way the
     * guard would. $credentials carries the password under `password`. Never rewrites the hash.
     *
     * @param array<string, mixed> $credentials
     */
    public function acceptedForm(UserProvider $provider, Authenticatable $user, #[SensitiveParameter] array $credentials): ?string;

    /**
     * As acceptedForm(), for a sign-in: when only the password as received matches, the stored
     * hash is rewritten from the normalised form through the provider, so the account moves onto
     * the normalised hash without a reset. No event is fired and no session ends: the password
     * did not change, only the bytes it is hashed from.
     *
     * Returns the form that the provider accepts once that is done, or null.
     *
     * @param array<string, mixed> $credentials
     */
    public function signInForm(UserProvider $provider, Authenticatable $user, #[SensitiveParameter] array $credentials): ?string;
}
