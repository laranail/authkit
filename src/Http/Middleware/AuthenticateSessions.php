<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Auth\SessionGuard;
use Illuminate\Auth\AuthenticationException;
use Symfony\Component\HttpFoundation\Response;
use Simtabi\Laranail\AuthKit\Support\SessionGuards;
use Simtabi\Laranail\AuthKit\Support\SessionRevocations;
use Illuminate\Contracts\Session\Middleware\AuthenticatesSessions;

/**
 * Ends a browser session whose account's password has changed, or whose sessions were revoked.
 *
 * Laravel's `auth.session` middleware does this by comparing the password hash stored in the
 * session with the account's current one, but it checks only the default guard. On a multi-guard
 * application, or on a token request beside a browser session, that checks the wrong guard and the
 * old browser survives. This checks every configured session guard and stores the current hash
 * again after the response, so the same browser that just changed its password stays signed in.
 *
 * The package pushes this onto the `web` middleware group on boot; the API group is untouched and
 * guests pass straight through.
 */
final readonly class AuthenticateSessions implements AuthenticatesSessions
{
    public function __construct(
        private SessionGuards $guards,
        private SessionRevocations $revocations,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        $guards = $this->guards->all();
        $session = $request->session();
        $expired = [];

        foreach ($guards as $name => $guard) {
            $user = $guard->user();

            if ($user === null) {
                continue;
            }

            if ($this->revocations->revoked($session, $name, $user)) {
                $expired[$name] = $guard;

                continue;
            }

            // An account with no password is compared too, as the hash of nothing: the session
            // must not carry on once somebody, perhaps the address's real owner, sets one.
            $passwordHash = (string) $user->getAuthPassword();

            $key = 'password_hash_' . $name;
            $stored = $session->get($key);

            // A session signed in before this middleware was enabled has no hash to compare.
            // Recording the current one lets it continue rather than ending every live session on
            // deployment; from here on, a password change makes the stored value stale.
            if (! is_string($stored) || $stored === '') {
                $session->put($key, $guard->hashPasswordForCookie($passwordHash));

                continue;
            }

            if (! $this->matches($guard, $passwordHash, $stored)) {
                $expired[$name] = $guard;
            }
        }

        if ($expired !== []) {
            foreach ($expired as $guard) {
                $guard->logoutCurrentDevice();
            }

            $session->flush();

            throw new AuthenticationException('Unauthenticated.', array_keys($expired));
        }

        $response = $next($request);

        // Refresh from the guards that still hold a user. A password change made during this
        // request has just written the new hash; storing it keeps this browser signed in while
        // every other browser's stored hash stays stale and fails its next request.
        foreach ($guards as $name => $guard) {
            $user = $guard->user();

            if ($user === null) {
                continue;
            }

            $session->put('password_hash_' . $name, $guard->hashPasswordForCookie((string) $user->getAuthPassword()));
        }

        return $response;
    }

    private function matches(SessionGuard $guard, string $passwordHash, string $stored): bool
    {
        return hash_equals($guard->hashPasswordForCookie($passwordHash), $stored)
            || hash_equals($passwordHash, $stored);
    }
}
