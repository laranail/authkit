<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use DateTimeInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\TokenResult;
use Illuminate\Auth\Access\AuthorizationException;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;
use Simtabi\Laranail\AuthKit\Contracts\IssueTokenForUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;

class IssueTokenForUser implements IssueTokenForUserInterface
{
    public function __construct(
        private TokenIssuerRegistryInterface $issuers,
        private AccountStatusInterface $accounts,
    ) {}

    /**
     * @throws AuthorizationException when the account may not sign in: every first factor the token
     *                                API offers ends here, so none of them can route around it
     */
    public function execute(
        Authenticatable $user,
        ?string $name = null,
        ?array $abilities = null,
        ?DateTimeInterface $expiresAt = null,
        bool $twoFactorVerified = false,
    ): TokenResult {
        if (! $this->accounts->canSignIn($user)) {
            throw new AuthorizationException(__('laranail/authkit::messages.account_unavailable'));
        }

        return $this->issuers->issue($user, $name, $abilities, $expiresAt, $twoFactorVerified);
    }
}
