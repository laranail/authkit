<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Session\Middleware\AuthenticatesSessions;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\GuardSignOut;
use Simtabi\Laranail\AuthKit\Support\SessionGuards;
use Simtabi\Laranail\AuthKit\Support\SessionLifetime;
use Simtabi\Laranail\AuthKit\Support\SessionRevocations;
use Symfony\Component\HttpFoundation\Response;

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
    /** Which password a pending second factor was proved against. */
    private const string PENDING_STAMP = 'authkit_two_factor_pending_stamp';

    public function __construct(
        private SessionGuards $guards,
        private SessionRevocations $revocations,
        private SessionLifetime $lifetime,
        private GuardSignOut $signOut,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        $guards = $this->guards->all();
        $session = $request->session();
        $expired = [];
        $pending = $this->pendingSecondFactor($session);
        $this->endStalePendingSecondFactor($session, $guards, $pending);

        foreach ($guards as $name => $guard) {
            $user = $guard->user();

            if ($user === null) {
                continue;
            }

            if ($this->revocations->revoked($session, $name, $user)
                || (! $this->checksLifetimeItself($request) && $this->lifetime->ended($session, $name))) {
                $expired[$name] = $guard;

                continue;
            }

            // An account with no password is compared too, as the hash of nothing: the session
            // must not carry on once somebody, perhaps the address's real owner, sets one.
            $passwordHash = (string) $user->getAuthPassword();

            $key = 'password_hash_'.$name;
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
            foreach ($expired as $name => $guard) {
                ($this->signOut)($session, $name, $guard, currentDeviceOnly: true);
            }

            // With another guard still signed in the request goes on; its route refuses it if it
            // needed one that ended.
            if (array_filter($guards, static fn (SessionGuard $guard): bool => $guard->check()) === []) {
                throw new AuthenticationException('Unauthenticated.', array_keys($expired));
            }
        }

        $response = $next($request);

        $this->stampPendingSecondFactor($session, $guards);

        // Refresh from the guards that still hold a user. A password change made during this
        // request has just written the new hash; storing it keeps this browser signed in while
        // every other browser's stored hash stays stale and fails its next request.
        foreach ($guards as $name => $guard) {
            $user = $guard->user();

            if ($user === null) {
                continue;
            }

            $session->put('password_hash_'.$name, $guard->hashPasswordForCookie((string) $user->getAuthPassword()));
        }

        return $response;
    }

    /**
     * Whether the route has the session lock, which ends an over-age session itself and says why.
     */
    private function checksLifetimeItself(Request $request): bool
    {
        $route = $request->route();

        if (! $route instanceof Route) {
            return false;
        }

        foreach ($route->gatherMiddleware() as $middleware) {
            if (is_string($middleware) && ($middleware === AuthKit::unlockedMiddleware() || str_ends_with($middleware, '\\RequireUnlockedSession'))) {
                return true;
            }
        }

        return false;
    }

    /**
     * A sign-in that has proved its password and owes the second factor, as the preset,
     * authkit-social-login and Fortify's own controllers keep it in the session.
     *
     * @return array{guard: string, user_id: string}|null
     */
    private function pendingSecondFactor(Session $session): ?array
    {
        $pending = $session->get(AuthKit::TWO_FACTOR_PENDING);

        if (is_array($pending) && is_string($pending['guard'] ?? null) && is_scalar($pending['user_id'] ?? null)) {
            return ['guard' => $pending['guard'], 'user_id' => (string) $pending['user_id']];
        }

        $id = $session->get('login.id');

        // @facade-call-exempt: Fortify's own guard setting, read per request.
        return is_scalar($id) ? ['guard' => (string) config('fortify.guard', 'web'), 'user_id' => (string) $id] : null;
    }

    /**
     * @param  array<string, SessionGuard>  $guards
     * @param  array{guard: string, user_id: string}  $pending
     */
    private function passwordDigest(array $guards, array $pending): ?string
    {
        $user = ($guards[$pending['guard']] ?? null)?->getProvider()->retrieveById($pending['user_id']);

        return $user === null ? null : hash('sha256', (string) $user->getAuthPassword());
    }

    /**
     * @param  array<string, SessionGuard>  $guards
     * @param  array{guard: string, user_id: string}|null  $pending
     */
    private function endStalePendingSecondFactor(Session $session, array $guards, ?array $pending): void
    {
        $stamp = $session->get(self::PENDING_STAMP);

        if ($pending === null || ! is_array($stamp) || ($stamp['for'] ?? null) !== $pending) {
            return;
        }

        if ($this->passwordDigest($guards, $pending) !== ($stamp['password'] ?? null)) {
            $session->forget([AuthKit::TWO_FACTOR_PENDING, 'login.id', 'login.remember', self::PENDING_STAMP]);
        }
    }

    /** @param array<string, SessionGuard> $guards */
    private function stampPendingSecondFactor(Session $session, array $guards): void
    {
        $pending = $this->pendingSecondFactor($session);

        if ($pending === null) {
            $session->forget(self::PENDING_STAMP);

            return;
        }

        $stamp = $session->get(self::PENDING_STAMP);

        // Stamped once, when it first appears: a later password change must not refresh it.
        if (! is_array($stamp) || ($stamp['for'] ?? null) !== $pending) {
            $session->put(self::PENDING_STAMP, ['for' => $pending, 'password' => $this->passwordDigest($guards, $pending)]);
        }
    }

    private function matches(SessionGuard $guard, string $passwordHash, string $stored): bool
    {
        return hash_equals($guard->hashPasswordForCookie($passwordHash), $stored)
            || hash_equals($passwordHash, $stored);
    }
}
