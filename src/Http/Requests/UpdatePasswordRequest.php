<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\ActiveGuard;
use Simtabi\Laranail\AuthKit\Rules\CurrentPassword;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

class UpdatePasswordRequest extends FormRequest
{
    /**
     * With a normaliser that is on, the current password is checked in both its forms by the
     * package's own rule; otherwise by Laravel's `current_password:<guard>`, exactly as before.
     *
     * @return array<string, array<int, mixed>>
     */
    public static function rulesFor(string $guard, ?PasswordNormalizerInterface $passwords = null, ?AuthFactory $auth = null): array
    {
        $current = $passwords !== null && $auth !== null && $passwords->enabled()
            ? new CurrentPassword($auth, $passwords, $guard)
            : "current_password:{$guard}";

        return [
            'current_password' => ['required', 'string', $current],
            'password'         => ['required', 'string', ...AuthKit::passwordRules($guard), 'confirmed'],
        ];
    }

    /** @return array<string, string> */
    public static function messagesFor(): array
    {
        return [
            'current_password.current_password' => __('laranail/authkit::messages.current_password_mismatch'),
        ];
    }

    /**
     * Resolved through the container, as Laravel calls `rules()`, so the normaliser is injected.
     *
     * @return array<string, array<int, mixed>>
     */
    public function rules(PasswordNormalizerInterface $passwords, AuthFactory $auth, ?ActiveGuard $activeGuard = null): array
    {
        // @facade-call-exempt: FormRequest rules() is resolved by the validator; the optional argument keeps direct callers working.
        $guard = ($activeGuard ?? app(ActiveGuard::class))->resolve($this);

        return self::rulesFor(guard: $guard, passwords: $passwords, auth: $auth);
    }

    /** @return array<string, string> */
    public function messages(): array
    {
        return self::messagesFor();
    }
}
