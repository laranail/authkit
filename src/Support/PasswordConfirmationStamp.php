<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Session\Session;
use Illuminate\Contracts\Auth\Factory as AuthFactory;

/**
 * Who a password confirmation was given by.
 *
 * Laravel records one timestamp with no guard or account on it, so a confirmation given on one
 * guard satisfied `password.confirm` on every other in the same browser.
 */
final readonly class PasswordConfirmationStamp
{
    /** Laravel's own key. */
    public const string CONFIRMED_AT = 'auth.password_confirmed_at';

    public const string KEY = 'laranail_authkit_password_confirmation';

    public function __construct(
        private AuthFactory $auth,
        private CurrentGuard $current,
    ) {}

    /** Put the request's guard and account on the confirmation the session now holds. */
    public function record(Session $session): void
    {
        $owner = $this->owner();

        if ($owner !== null) {
            $session->put(self::KEY, [...$owner, 'at' => $session->get(self::CONFIRMED_AT)]);
        }
    }

    /**
     * False when the confirmation was given by another guard or account than the one asking. A
     * confirmation recorded outside the `web` group carries no stamp and is left as Laravel reads it.
     */
    public function counts(Session $session): bool
    {
        $stamp = $session->get(self::KEY);

        if (! is_array($stamp) || ($stamp['at'] ?? null) !== $session->get(self::CONFIRMED_AT)) {
            return true;
        }

        $owner = $this->owner();

        return $owner !== null && ($stamp['guard'] ?? null) === $owner['guard'] && ($stamp['id'] ?? null) === $owner['id'];
    }

    /** @return array{guard: string, id: string}|null */
    private function owner(): ?array
    {
        $user = $this->auth->guard()->user();

        if ($user === null) {
            return null;
        }

        return [
            'guard' => $this->current->sessionGuardFor($user) ?? $this->current->name(),
            'id'    => (string) $user->getAuthIdentifier(),
        ];
    }
}
