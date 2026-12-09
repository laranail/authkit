<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * Refuses a password the configured hasher would silently shorten.
 *
 * bcrypt, Laravel's default driver, reads only the first 72 bytes of its input. A longer password
 * is accepted and hashed as its first 72 bytes, so two passwords sharing those bytes are the same
 * password, and the part the user believes protects them does nothing. A 64-character password can
 * pass 72 bytes once it holds non-ASCII characters. Refusing it with a message is the honest choice;
 * argon2id has no such limit, which is why `docs/passwords.md` recommends it.
 */
final readonly class PasswordFitsHasher implements ValidationRule
{
    public const int BCRYPT_BYTES = 72;

    public function __construct(
        private string $driver,
    ) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if ($this->driver === 'bcrypt' && is_string($value) && strlen($value) > self::BCRYPT_BYTES) {
            $fail(__('laranail/authkit::messages.password_too_long_for_hasher', ['bytes' => self::BCRYPT_BYTES]));
        }
    }
}
