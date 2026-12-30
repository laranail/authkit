<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Throwable;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Requires the current API token to carry the abilities (Sanctum) or scopes (Passport) a route names.
 *
 * The check is deliberately backend-agnostic. Sanctum stores abilities on a personal access token
 * reachable through `HasApiTokens::currentAccessToken()` / `tokenCan()`; Passport exposes scopes
 * through `OAuthenticatable::tokenCan()`, `AccessToken::can()` or the `oauth_scopes` / `scopes`
 * attributes. Passport is not a dependency of this package, so both shapes are checked by duck
 * typing rather than by importing its classes.
 *
 * Every token shape fails closed: a token with no abilities, an empty ability list, a malformed
 * list or a non-wildcard token missing the required ability is refused. A wildcard (`*`) token
 * satisfies every requirement. Session/transient authentication (a browser session, Sanctum's
 * `TransientToken`) carries the user's own authority and is not narrowed by token abilities.
 * `Sanctum::actingAs()` mocks a token, so a test passes it the abilities the route needs.
 */
final class RequireTokenAbility
{
    public function handle(Request $request, Closure $next, string ...$abilities): Response
    {
        $user = $request->user();

        if ($user === null) {
            abort(401);
        }

        $required = array_values(array_filter(
            array_map(static fn (string $ability): string => trim($ability), $abilities),
            static fn (string $ability): bool => $ability !== '',
        ));

        if ($required === []) {
            return $this->refuse();
        }

        $hasAccessToken = method_exists($user, 'currentAccessToken');
        $token = $hasAccessToken ? $user->currentAccessToken() : null;

        if ($token === null) {
            // A model exposing `tokenCan()` without Sanctum/Passport's access-token accessor is
            // still checked directly, rather than being treated as a session.
            if (! $hasAccessToken && method_exists($user, 'tokenCan')) {
                return $this->allows($user, null, $required) ? $next($request) : $this->refuse();
            }

            // No access token on a session-authenticated request (a browser session or a test
            // helper such as `$this->actingAs($user, 'sanctum')`). A bearer request without an
            // inspectable token fails closed instead of bypassing the check.
            if (! $request->bearerToken()) {
                return $next($request);
            }

            return $this->refuse();
        }

        if (! is_object($token)) {
            return $this->refuse();
        }

        return $this->allows($user, $token, $required) ? $next($request) : $this->refuse();
    }

    /**
     * @param list<string> $required
     */
    private function allows(object $user, ?object $token, array $required): bool
    {
        foreach ($required as $ability) {
            // `a|b` is satisfied by either.
            $any = array_filter(explode('|', $ability), fn (string $one): bool => $this->can($user, $token, $one));

            if ($any === []) {
                return false;
            }
        }

        return true;
    }

    private function can(object $user, ?object $token, string $ability): bool
    {
        if (method_exists($user, 'tokenCan')) {
            try {
                return (bool) $user->tokenCan($ability);
            } catch (Throwable) {
                // A user model whose `tokenCan()` cannot read a generic token shape falls through
                // to the token itself below.
            }
        }

        if ($token !== null && method_exists($token, 'can')) {
            try {
                return (bool) $token->can($ability);
            } catch (Throwable) {
                return false;
            }
        }

        if ($token === null) {
            return false;
        }

        $abilities = $this->abilitiesOf($token);

        return $abilities !== null
            && (in_array('*', $abilities, true) || in_array($ability, $abilities, true));
    }

    /**
     * @return list<string>|null
     */
    private function abilitiesOf(object $token): ?array
    {
        foreach (['abilities', 'oauth_scopes', 'scopes'] as $attribute) {
            $value = $this->attributeOf($token, $attribute);

            if ($value === null) {
                continue;
            }

            if (! is_array($value)) {
                return null;
            }

            $abilities = [];

            foreach ($value as $ability) {
                if (! is_string($ability) || $ability === '') {
                    return null;
                }

                $abilities[] = $ability;
            }

            return $abilities;
        }

        return null;
    }

    private function attributeOf(object $token, string $attribute): mixed
    {
        try {
            if (isset($token->{$attribute})) {
                return $token->{$attribute};
            }
        } catch (Throwable) {
            // Fall through to the accessor shapes below.
        }

        if (method_exists($token, 'getAttribute')) {
            try {
                $value = $token->getAttribute($attribute);

                if ($value !== null) {
                    return $value;
                }
            } catch (Throwable) {
                // Fall through to `toArray()`.
            }
        }

        if (method_exists($token, 'toArray')) {
            try {
                $values = $token->toArray();

                if (is_array($values) && array_key_exists($attribute, $values)) {
                    return $values[$attribute];
                }
            } catch (Throwable) {
                // Fall through to fail closed.
            }
        }

        return null;
    }

    private function refuse(): Response
    {
        return response()->json([
            'status' => 'failed',
            'data'   => [
                'reason'  => 'insufficient_token_abilities',
                'message' => __('laranail/authkit::messages.insufficient_token_abilities'),
            ],
        ], 403);
    }
}
