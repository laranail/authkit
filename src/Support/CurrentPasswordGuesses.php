<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository as Config;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;

/**
 * The budget for wrong current passwords where a locked holder is still let through.
 *
 * Changing the password and deleting the account both ask for it, and both stay open to a locked
 * account, so lockout alone does not stop a stolen token or an unattended browser guessing there.
 * Each wrong one counts toward lockout, and an account gets ten an hour: above the delete route's
 * own throttle of six, so that keeps answering as it did.
 */
final readonly class CurrentPasswordGuesses
{
    private const int ALLOWED = 10;

    private const int WINDOW_SECONDS = 3600;

    public function __construct(
        private RateLimiter $limiter,
        private Config $config,
        private AccountKey $accounts,
        private AccountLockoutInterface $lockout,
    ) {}

    /** Before the hash is looked at, so a spent budget never says whether a guess was right. */
    public function assertLeft(Authenticatable $user): void
    {
        $key = $this->key($user);

        if ($this->limiter->tooManyAttempts($key, self::ALLOWED)) {
            throw $this->lockout->lockedException($this->limiter->availableIn($key));
        }
    }

    /** Throws the lockout refusal when this failure locks the account, or it is already locked. */
    public function failed(Authenticatable $user): void
    {
        $this->limiter->hit($this->key($user), self::WINDOW_SECONDS);
        $retryAfter = $this->lockout->recordFailure($user, $this->guard());

        if ($retryAfter > 0) {
            throw $this->lockout->lockedException($retryAfter);
        }
    }

    public function succeeded(Authenticatable $user): void
    {
        $this->limiter->clear($this->key($user));
    }

    private function key(Authenticatable $user): string
    {
        return 'authkit:current-password:' . $this->accounts->for($user, $this->guard());
    }

    private function guard(): string
    {
        return (string) $this->config->get('laranail.authkit.guard', 'web');
    }
}
