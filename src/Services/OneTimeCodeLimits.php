<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Translation\Translator;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/**
 * Two budgets per account, keyed on the account rather than the address.
 *
 * **The verification budget is a mitigation, not extra caution.** `OneTimeCodes` bounds guesses
 * against one code with `max_attempts`, but issuing a new code deletes the old row and resets that
 * counter -- so five wrong guesses, a resend, and five more is an unbounded bypass of it, and the
 * route throttle is per-IP and does not bound it either. This counter lives outside the code row,
 * so a resend does not reset it. Delete it and that bypass reopens.
 *
 * **The send budget exists for a different harm**: making a victim's phone ring, on the
 * application's bill. A cooldown stops a tight loop and a daily cap stops a slow one.
 *
 * Keyed on `AccountKey`, so neither budget can be escaped by presenting another alias of the same
 * account, and neither key contains an address.
 */
final class OneTimeCodeLimits implements OneTimeCodeLimitsInterface
{
    public function __construct(
        private Repository $config,
        private Translator $translator,
        private RateLimiter $limiter,
        private AccountKey $accountKey,
    ) {}

    /** Throws with the seconds remaining, so a caller can answer 429 with `retry_after`. */
    public function assertCanSend(Authenticatable $user, OneTimeCodePurpose $purpose): void
    {
        $cooldown = $this->key($user, 'send-cooldown', $purpose);
        $daily = $this->key($user, 'send-daily', $purpose);

        if ($this->limiter->tooManyAttempts($cooldown, 1)) {
            $this->refuse($this->limiter->availableIn($cooldown));
        }

        if ($this->limiter->tooManyAttempts($daily, max(1, (int) $this->config->get('laranail.authkit.one_time_code.resend_daily_max', 10)))) {
            $this->refuse($this->limiter->availableIn($daily));
        }
    }

    public function recordSend(Authenticatable $user, OneTimeCodePurpose $purpose): void
    {
        $this->limiter->hit(
            $this->key($user, 'send-cooldown', $purpose),
            max(1, (int) $this->config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60)),
        );

        // A rolling 24 hours rather than a calendar day: a cap that resets at midnight hands an
        // attacker two full allowances either side of it.
        $this->limiter->hit($this->key($user, 'send-daily', $purpose), 86400);
    }

    public function assertCanVerify(Authenticatable $user): void
    {
        $key = $this->key($user, 'verify', null);
        $max = max(1, (int) $this->config->get('laranail.authkit.one_time_code.verify_max_attempts', 10));

        if ($this->limiter->tooManyAttempts($key, $max)) {
            $this->refuse($this->limiter->availableIn($key));
        }
    }

    /** Only a failure is counted: a correct code consumes the budget's reason to exist. */
    public function recordVerifyFailure(Authenticatable $user): void
    {
        $this->limiter->hit(
            $this->key($user, 'verify', null),
            max(1, (int) $this->config->get('laranail.authkit.one_time_code.verify_window_minutes', 10)) * 60,
        );
    }

    public function clearVerifyFailures(Authenticatable $user): void
    {
        $this->limiter->clear($this->key($user, 'verify', null));
    }

    private function key(Authenticatable $user, string $bucket, ?OneTimeCodePurpose $purpose): string
    {
        $guard = (string) $this->config->get('laranail.authkit.guard', 'web');

        return 'authkit:one-time-code:' . $bucket . ':'
            . ($purpose === null ? '' : $purpose->value . ':')
            . $this->accountKey->for($user, $guard);
    }

    private function refuse(int $seconds): never
    {
        $seconds = max(1, $seconds);

        throw new TooManyRequestsHttpException($seconds, $this->translator->get(
            'laranail/authkit::messages.one_time_code_too_many',
            ['seconds' => $seconds],
        ));
    }
}
