<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

/**
 * Laravel's `current_password` rule, accepting the normalised form of the password as well as the
 * form as received. Used in its place only while `passwords.normalize_unicode` is on; with it off
 * the string rule `current_password:<guard>` is used unchanged.
 */
final readonly class CurrentPassword implements ValidationRule
{
    public function __construct(
        private AuthFactory $auth,
        private PasswordNormalizerInterface $passwords,
        private string $guard,
    ) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $user = $this->auth->guard($this->guard)->user();

        if ($user === null || ! is_string($value) || $this->passwords->matchingForm($value, $user->getAuthPassword()) === null) {
            $fail('laranail/authkit::messages.current_password_mismatch')->translate();
        }
    }
}
