<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Rules;

use Closure;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\ValidationRule;
use Simtabi\Laranail\Password\Rules\UnusedPassword;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

/**
 * laranail/password's `UnusedPassword`, asked about each form authkit could have hashed.
 *
 * A remembered hash may be of the password as typed, written before `passwords.normalize_unicode`
 * was on, or of its normal form, written after. So the candidate is checked in both, as
 * `PasswordNormalizerInterface::matchingForm()` checks a sign-in. The repository's failure
 * handling and messages are laranail/password's, unchanged: a history that cannot be read
 * refuses the change.
 */
final readonly class PasswordNotReused implements ValidationRule
{
    public function __construct(
        private Authenticatable $user,
        private PasswordNormalizerInterface $passwords,
        private Container $container,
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

        // Resolved from the container and told its subject explicitly. The rule takes a reuse
        // checker, an auth factory and the shared PasswordPolicy, so `new UnusedPassword(user: ...)`
        // no longer parses -- and `->for($user)` is now required rather than inferred: with no
        // subject the rule throws MissingPasswordSubject instead of quietly passing, which is what
        // the package this replaces did whenever nobody was signed in.
        //
        // Resolved once, outside the loop: the binding is `bind`, so this is a fresh instance
        // whose subject cannot leak into another rule, and validate() holds no per-call state.
        $rule = $this->container->make(UnusedPassword::class)->for($this->user);

        foreach (array_unique([$this->passwords->normalize($value), $value]) as $form) {
            $rule->validate($attribute, $form, $once);

            if ($failed) {
                return;
            }
        }
    }
}
