<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Rules;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\ValidationRule;
use Simtabi\Laranail\PasswordHistory\Rules\UnusedPassword;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

/**
 * laranail/password-history's `UnusedPassword`, asked about each form authkit could have hashed.
 *
 * A remembered hash may be of the password as typed, written before `passwords.normalize_unicode`
 * was on, or of its normal form, written after. So the candidate is checked in both, as
 * `PasswordNormalizerInterface::matchingForm()` checks a sign-in. The store's failure handling and
 * messages are password-history's, unchanged: a history that cannot be read refuses the change.
 */
final readonly class PasswordNotReused implements ValidationRule
{
    public function __construct(
        private Authenticatable $user,
        private PasswordNormalizerInterface $passwords,
    ) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value) || $value === '') {
            return;
        }

        $failed = false;
        $once = static function (string $message) use ($fail, &$failed): mixed {
            $failed = true;

            return $fail($message);
        };

        foreach (array_unique([$this->passwords->normalize($value), $value]) as $form) {
            new UnusedPassword(user: $this->user)->validate($attribute, $form, $once);

            if ($failed) {
                return;
            }
        }
    }
}
