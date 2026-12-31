<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Session\Session;
use Illuminate\Contracts\Auth\StatefulGuard;

/**
 * Ends one guard's sign-in in a browser session that may hold others.
 *
 * With no other guard signed in, the whole session is invalidated, as Laravel's own sign-out does.
 * With another, only what belongs to this guard is removed and the session id is replaced, so the
 * other stays signed in. Data the application itself put in the session then stays too.
 */
final readonly class GuardSignOut
{
    public function __construct(private SessionGuards $guards) {}

    /** @param bool $currentDeviceOnly keep the account's other browsers' remember cookies working */
    public function __invoke(Session $session, string $name, StatefulGuard $guard, bool $currentDeviceOnly = false): void
    {
        $currentDeviceOnly && $guard instanceof SessionGuard ? $guard->logoutCurrentDevice() : $guard->logout();

        $this->forget($session, $name);
    }

    /** Remove the guard's state from the session. The guard itself must be signed out already. */
    public function forget(Session $session, string $name): void
    {
        foreach ($this->guards->all() as $other => $guard) {
            if ($other !== $name && $guard->check()) {
                $this->forgetKeys($session, $name);
                $session->migrate(true);
                $session->regenerateToken();

                return;
            }
        }

        $session->invalidate();
        $session->regenerateToken();
    }

    private function forgetKeys(Session $session, string $name): void
    {
        $session->forget([
            SessionStamp::key($name),
            'password_hash_' . $name,
            AuthKit::TWO_FACTOR_VERIFIED,
            AuthKit::TWO_FACTOR_VERIFIED_FOR . '.' . $name,
            'url.intended',
        ]);

        if (($session->get(PasswordConfirmationStamp::KEY)['guard'] ?? null) === $name) {
            $session->forget([PasswordConfirmationStamp::KEY, PasswordConfirmationStamp::CONFIRMED_AT]);
        }

        if (($session->get(AuthKit::TWO_FACTOR_PENDING)['guard'] ?? null) === $name) {
            $session->forget(AuthKit::TWO_FACTOR_PENDING);
        }
    }
}
