<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use DateTimeInterface;
use InvalidArgumentException;
use Laravel\Sanctum\HasApiTokens;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\TokenResult;
use Simtabi\Laranail\AuthKit\Support\SharedAccounts;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerInterface;
use Laravel\Sanctum\PersonalAccessToken as SanctumPersonalAccessToken;

class SanctumTokenIssuer implements TokenIssuerInterface
{
    private const string TWO_FACTOR_VERIFIED = 'two-factor:verified';

    public function __construct(
        private Repository $config,
    ) {}

    public function issue(
        Authenticatable $user,
        ?string $name = null,
        ?array $abilities = null,
        ?DateTimeInterface $expiresAt = null,
        bool $twoFactorVerified = false,
    ): TokenResult {
        $tokenAbilities = array_values(array_filter(
            $abilities ?? $this->defaultAbilities(),
            fn (mixed $ability): bool => $ability !== self::TWO_FACTOR_VERIFIED,
        ));

        if ($twoFactorVerified) {
            $tokenAbilities[] = self::TWO_FACTOR_VERIFIED;
        }

        if (! method_exists($user, 'createToken')) {
            throw new InvalidArgumentException('The configured AuthKit user model cannot create Sanctum tokens.');
        }

        $token = $user->createToken(
            name: $name ?? 'api-token',
            abilities: $tokenAbilities,
            expiresAt: $expiresAt ?? $this->defaultExpiry(),
        );

        return new TokenResult(user: $user, token: $token->plainTextToken);
    }

    public function revokeCurrent(Authenticatable $user): void
    {
        $token = method_exists($user, 'currentAccessToken') ? $user->currentAccessToken() : null;

        if ($token instanceof SanctumPersonalAccessToken) {
            $token->delete();
        }
    }

    /**
     * Revoke every Sanctum token the account holds, through `tokens()` relations only.
     *
     * Only a model that uses Sanctum's `HasApiTokens` can hold one. Querying the token table by a
     * morph type taken from configuration instead deleted another model's tokens whenever ids
     * collided (an Admin with id 5 revoked User 5's tokens and kept its own), and a model without
     * the trait made every password reset hit a token table the application may not have.
     */
    public function revokeAll(Authenticatable $user): void
    {
        // The account's other classes too: claiming or deleting it through a Passport model must
        // end the Sanctum tokens its `User` class issued.
        $accounts = $user instanceof Model ? [$user, ...SharedAccounts::of($user)] : [$user];

        foreach ($accounts as $account) {
            if ($account instanceof Model && method_exists($account, 'tokens') && in_array(HasApiTokens::class, class_uses_recursive($account), true)) {
                $account->tokens()->delete();
            }
        }
    }

    /**
     * Both defaults come from configuration rather than being fixed here, because both were once
     * fixed here in the least safe way available: every token was minted with the wildcard ability
     * `*` and no expiry. A wildcard token can do anything its owner can, so a leaked one is a full
     * account compromise; a token with no expiry recovered from a log or an old backup never stops
     * working, and Sanctum's own `sanctum.expiration` is null by default.
     *
     * Abilities fail closed: a missing key, an empty array, or a non-array value issues a token
     * with no abilities instead of silently widening it to the wildcard. `*` is kept only when
     * the configuration explicitly contains it.
     *
     * @return array<int, string>
     */
    private function defaultAbilities(): array
    {
        $abilities = $this->config->get('laranail.authkit.tokens.abilities');

        if (! is_array($abilities)) {
            return [];
        }

        return array_values(array_filter($abilities, is_string(...)));
    }

    /**
     * A null lifetime defers to Sanctum's own `sanctum.expiration`, which is the only way to opt out
     * of expiry deliberately rather than silently inherit none.
     */
    private function defaultExpiry(): ?DateTimeInterface
    {
        $minutes = $this->config->get('laranail.authkit.tokens.expires_after_minutes');

        if ($minutes === null || ! is_numeric($minutes) || (int) $minutes <= 0) {
            return null;
        }

        return now()->addMinutes((int) $minutes);
    }
}
