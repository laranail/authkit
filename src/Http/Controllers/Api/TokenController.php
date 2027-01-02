<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use LogicException;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Http\JsonResponse;
use Illuminate\Database\Eloquent\Model;
use Laravel\Sanctum\PersonalAccessToken;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Events\TokensRevoked;
use Illuminate\Database\Eloquent\Relations\MorphMany;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/**
 * The signed-in account's Sanctum tokens: list them, revoke one, or revoke every other one.
 *
 * Registered only when `tokens.driver` is `sanctum`; another driver owns its own tokens.
 */
final class TokenController
{
    use ResolvesAuthenticatedUser;

    public function __construct(private Dispatcher $events) {}

    public function index(Request $request): JsonResponse
    {
        $user = $this->authenticatedUserModel($request);
        $current = $this->currentTokenKey($user);

        $tokens = $this->tokens($user)->orderByDesc('created_at')->get()->map(static fn (Model $token): array => [
            'id'           => $token->getKey(),
            'name'         => $token->getAttribute('name'),
            'abilities'    => $token->getAttribute('abilities'),
            'last_used_at' => $token->getAttribute('last_used_at')?->toIso8601String(),
            'expires_at'   => $token->getAttribute('expires_at')?->toIso8601String(),
            'created_at'   => $token->getAttribute('created_at')?->toIso8601String(),
            'current'      => $current !== null && (string) $token->getKey() === (string) $current,
        ])->values()->all();

        return response()->json(['status' => 'success', 'data' => ['tokens' => $tokens]])
            ->header('Cache-Control', 'no-store');
    }

    /** Revoke one of the account's own tokens; another account's id answers 404, as a missing one does. */
    public function destroy(Request $request, string $token): Response
    {
        $user = $this->authenticatedUserModel($request);

        abort_if($this->tokens($user)->whereKey($token)->delete() === 0, 404);

        $this->events->dispatch(new TokensRevoked($user::class, (string) $user->getAuthIdentifier(), 'one'));

        return response()->noContent();
    }

    /** Revoke every token but the one making this request. */
    public function destroyOthers(Request $request): JsonResponse
    {
        $user = $this->authenticatedUserModel($request);
        $current = $this->currentTokenKey($user);

        $query = $this->tokens($user);

        if ($current !== null) {
            $query->whereKeyNot($current);
        }

        $revoked = $query->delete();

        $this->events->dispatch(new TokensRevoked($user::class, (string) $user->getAuthIdentifier(), 'others'));

        return response()->json(['status' => 'success', 'data' => ['revoked' => $revoked]]);
    }

    /** @return MorphMany<PersonalAccessToken, covariant Model> */
    private function tokens(Authenticatable&Model $user): MorphMany
    {
        if (! method_exists($user, 'tokens')) {
            throw new LogicException(sprintf(
                'laranail/authkit lists Sanctum tokens, so [%s] must use Laravel\Sanctum\HasApiTokens.',
                $user::class,
            ));
        }

        return $user->tokens();
    }

    private function currentTokenKey(Authenticatable $user): mixed
    {
        $token = method_exists($user, 'currentAccessToken') ? $user->currentAccessToken() : null;

        return $token instanceof Model ? $token->getKey() : null;
    }
}
