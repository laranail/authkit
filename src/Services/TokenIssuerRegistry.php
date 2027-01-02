<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use DateTimeInterface;
use InvalidArgumentException;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Events\TokenIssued;
use Simtabi\Laranail\AuthKit\Support\TokenResult;
use Simtabi\Laranail\AuthKit\Events\TokensRevoked;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerInterface;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;

class TokenIssuerRegistry implements TokenIssuerRegistryInterface
{
    /** @var array<string, TokenIssuerInterface> */
    private array $issuers = [];

    public function __construct(
        private Repository $config,
        private Dispatcher $events,
        private AccountLockoutInterface $lockout,
        private SessionStatesInterface $sessions,
    ) {}

    public function register(string $driver, TokenIssuerInterface $issuer): void
    {
        $this->issuers[$driver] = $issuer;
    }

    public function issue(
        Authenticatable $user,
        ?string $name = null,
        ?array $abilities = null,
        ?DateTimeInterface $expiresAt = null,
        bool $twoFactorVerified = false,
    ): TokenResult {
        $this->lockout->assertUnlocked($user, (string) $this->config->get('laranail.authkit.guard', 'web'));
        $driver = (string) $this->config->get('laranail.authkit.tokens.driver', 'sanctum');
        $result = $this->selectedIssuer()->issue($user, $name, $abilities, $expiresAt, $twoFactorVerified);
        $this->events->dispatch(new TokenIssued($user::class, (string) $user->getAuthIdentifier(), $driver));

        // Over `sessions.max_per_account`, the least recently used tokens make way for this one.
        $this->sessions->enforceTokenCap($user);

        return $result;
    }

    public function revokeCurrent(Authenticatable $user): void
    {
        foreach ($this->issuers as $issuer) {
            $issuer->revokeCurrent($user);
        }

        $this->events->dispatch(new TokensRevoked($user::class, (string) $user->getAuthIdentifier(), 'current'));
    }

    public function revokeAll(Authenticatable $user): void
    {
        foreach ($this->issuers as $issuer) {
            $issuer->revokeAll($user);
        }

        $this->events->dispatch(new TokensRevoked($user::class, (string) $user->getAuthIdentifier(), 'all'));
    }

    private function selectedIssuer(): TokenIssuerInterface
    {
        $driver = (string) $this->config->get('laranail.authkit.tokens.driver', 'sanctum');

        return $this->issuers[$driver]
            ?? throw new InvalidArgumentException("The AuthKit token issuer [{$driver}] is not registered.");
    }
}
