<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Database\Query\Builder;
use Illuminate\Database\DatabaseManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Support\LoginAttempt;
use Simtabi\Laranail\AuthKit\Support\LoginHistory;
use Simtabi\Laranail\AuthKit\Support\LoginRiskAssessment;
use Simtabi\Laranail\AuthKit\Events\SuspiciousLoginDetected;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskCheckInterface;
use Simtabi\Laranail\AuthKit\Notifications\SuspiciousLoginAlert;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface;
use Illuminate\Contracts\Notifications\Dispatcher as Notifications;

/**
 * Scores a successful sign-in against the account's own history and reports the unusual ones.
 *
 * Three decisions are load-bearing and deliberate:
 *
 * - **Nothing is stored in the clear.** The address and the client string are kept only as
 *   keyed digests. Every signal here needs equality and nothing more, and a keyed digest
 *   supports equality, so retaining the originals would buy no capability.
 * - **Nothing leaves the host.** There is no geolocation or reputation lookup, so no sign-in
 *   discloses a user's address to a third party, and the sign-in path makes no network call.
 * - **One definition of the account key.** `Support\AccountKey` owns it, so every feature agrees
 *   on what "the same account" means. This read "lockout owns the account key" while it was
 *   `AccountLockout::keyFor()`; that method is retained and forwards, so the call below is
 *   unchanged, but the definition no longer belongs to a feature that can be switched off.
 */
final class LoginRiskAssessor implements LoginRiskAssessorInterface
{
    /** @param list<LoginRiskCheckInterface> $checks */
    public function __construct(
        private DatabaseManager $db,
        private Repository $config,
        private Dispatcher $events,
        private Notifications $notifications,
        private AccountLockoutInterface $lockout,
        private array $checks,
        private AccountKey $accounts,
    ) {}

    public function enabled(): bool
    {
        return (bool) $this->config->get('laranail.authkit.suspicious_login.enabled', false);
    }

    /**
     * Record a sign-in and, when it succeeded, score it.
     *
     * A failed attempt is counted and nothing more: `Illuminate\Auth\Events\Failed` carries the
     * submitted credentials, and none of that payload reaches this method or the table.
     */
    public function record(
        Authenticatable $user,
        string $guard,
        ?string $ip,
        ?string $userAgent,
        bool $successful,
    ): ?LoginRiskAssessment {
        if (! $this->enabled()) {
            return null;
        }

        $attempt = new LoginAttempt(
            accountKey: $this->lockout->keyFor($user, $guard),
            guard: $guard,
            ipHash: $this->digest($ip),
            deviceHash: $this->digest($userAgent),
            occurredAt: now()->getTimestamp(),
        );

        if (! $successful) {
            $this->insert($user, $attempt, successful: false, score: 0, reasons: []);

            return null;
        }

        $history = $this->historyFor($attempt);

        $score = 0;
        $reasons = [];
        foreach ($this->checks as $check) {
            if (($reason = $check->evaluate($attempt, $history)) !== null) {
                $score += $check->score();
                $reasons[] = $reason;
            }
        }

        $suspicious = $score >= $this->threshold();

        // Written before notifying, so the attempt is recorded even if mail fails, and so this
        // sign-in joins the history the next one is judged against either way.
        $this->insert($user, $attempt, successful: true, score: $score, reasons: $reasons);

        if ($suspicious) {
            $this->events->dispatch(new SuspiciousLoginDetected(
                userType: $user::class,
                userId: (string) $user->getAuthIdentifier(),
                guard: $guard,
                score: $score,
                reasons: $reasons,
            ));

            $this->notify($user, $reasons);
        }

        return new LoginRiskAssessment($score, $reasons, $suspicious);
    }

    /** Remove retained attempts after account deletion, as lockout drops its counter. */
    public function forget(Authenticatable $user, string $guard): void
    {
        if ($this->enabled()) {
            $this->query()->where('account_key', $this->lockout->keyFor($user, $guard))->delete();
        }
    }

    /**
     * Drop attempts past the retention window. Call it from the application's scheduler: a
     * package owns no schedule, and retention is the application's obligation to honour.
     */
    public function prune(?int $days = null): int
    {
        $days = max(1, $days ?? (int) $this->config->get('laranail.authkit.suspicious_login.retain_days', 90));

        return $this->query()->where('occurred_at', '<', now()->getTimestamp() - $days * 86400)->delete();
    }

    private function historyFor(LoginAttempt $attempt): LoginHistory
    {
        $trusted = fn (): Builder => $this->query()
            ->whereNull('deleted_at')
            ->where('account_key', $attempt->accountKey)
            ->where('successful', true);

        $window = max(1, (int) $this->config->get('laranail.authkit.suspicious_login.failure_window_minutes', 60)) * 60;

        return new LoginHistory(
            hasTrustedHistory: $trusted()->exists(),
            ipSeen: $attempt->ipHash !== null && $trusted()->where('ip_hash', $attempt->ipHash)->exists(),
            deviceSeen: $attempt->deviceHash !== null && $trusted()->where('device_hash', $attempt->deviceHash)->exists(),
            recentFailures: $this->query()
                ->whereNull('deleted_at')
                ->where('account_key', $attempt->accountKey)
                ->where('successful', false)
                ->where('occurred_at', '>=', $attempt->occurredAt - $window)
                ->count(),
        );
    }

    /** @param list<string> $reasons */
    private function insert(Authenticatable $user, LoginAttempt $attempt, bool $successful, int $score, array $reasons): void
    {
        $this->query()->insert([
            'account_key' => $attempt->accountKey,
            ...$this->accounts->morph($user),
            'guard'       => $attempt->guard,
            'ip_hash'     => $attempt->ipHash,
            'device_hash' => $attempt->deviceHash,
            'successful'  => $successful,
            'risk_score'  => $score,
            'reasons'     => json_encode($reasons, JSON_THROW_ON_ERROR),
            'occurred_at' => $attempt->occurredAt,
        ]);
    }

    /** @param list<string> $reasons */
    private function notify(Authenticatable $user, array $reasons): void
    {
        if (! $this->config->get('laranail.authkit.suspicious_login.notify', true)) {
            return;
        }

        // A user model without the Notifiable trait cannot be routed to. Skip rather than fail:
        // alerting is a consequence of authentication and must never become a gate on it.
        if (! method_exists($user, 'notify') && ! method_exists($user, 'routeNotificationFor')) {
            return;
        }

        $this->notifications->send([$user], new SuspiciousLoginAlert($reasons));
    }

    /**
     * Reduce an address or a client string to a keyed digest.
     *
     * Keyed on the application key, so a digest is meaningless outside this application and
     * rotating that key unlinks the retained history rather than leaving it readable for ever.
     * Equality is the only operation any check performs, and a keyed digest preserves it.
     */
    private function digest(?string $value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }

        return hash_hmac('sha256', $value, (string) $this->config->get('app.key'));
    }

    private function threshold(): int
    {
        return max(1, (int) $this->config->get('laranail.authkit.suspicious_login.threshold', 25));
    }

    private function query(): Builder
    {
        return $this->db
            ->connection($this->config->get('laranail.authkit.suspicious_login.connection'))
            ->table($this->config->get('laranail.authkit.suspicious_login.table', 'authkit_login_attempts'));
    }
}
