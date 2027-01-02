<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Closure;
use Throwable;
use RuntimeException;
use DateTimeInterface;
use SensitiveParameter;
use Illuminate\Http\Request;
use Illuminate\Auth\SessionGuard;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Database\DatabaseManager;
use Laravel\Sanctum\PersonalAccessToken;
use Illuminate\Contracts\Session\Session;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\Savepoint;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Support\GuardPolicy;
use Simtabi\Laranail\AuthKit\Enums\SessionVerdict;
use Simtabi\Laranail\AuthKit\Events\SessionLocked;
use Simtabi\Laranail\AuthKit\Events\TokensRevoked;
use Simtabi\Laranail\AuthKit\Support\CurrentGuard;
use Simtabi\Laranail\AuthKit\Support\GuardSignOut;
use Simtabi\Laranail\AuthKit\Support\SessionStamp;
use Simtabi\Laranail\AuthKit\Events\SessionUnlocked;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordConfirmationsInterface;

final class SessionStates implements SessionStatesInterface
{
    /** Activity is written at most this often, so a busy client costs one write a minute, not one a request. */
    private const int ACTIVITY_RESOLUTION_SECONDS = 60;

    private const int LONGEST_ACCOUNT_IDLE_MINUTES = 1440;

    public function __construct(
        private DatabaseManager $db,
        private Repository $config,
        private Dispatcher $events,
        private AccountKey $accounts,
        private PasswordConfirmationsInterface $confirmations,
        private AuthFactory $auth,
        private BrowserSessionsInterface $browserSessions,
        private CurrentGuard $currentGuard,
        private GuardSignOut $signOut,
        private GuardPolicy $policy,
    ) {}

    /** The row of a token that is not a model: known by its id, so an adapter can name it. */
    public static function namedTokenKey(string $id): string
    {
        return hash('sha256', 'token|oauth|' . $id);
    }

    public function inspect(Request $request): SessionVerdict
    {
        $credential = $this->credential($request);

        if ($credential === null) {
            return SessionVerdict::Active;
        }

        $now = now()->getTimestamp();
        $state = $this->state($credential, $now);

        if ($this->hasExpired($state, $now, $this->guardOf($request->user()))) {
            $this->expire($request, $credential);

            return SessionVerdict::Expired;
        }

        if ($state['locked_at'] !== null) {
            return SessionVerdict::Locked;
        }

        $idle = $this->idleMinutes($request->user());

        if ($idle !== null && $now - $state['last_active_at'] >= $idle * 60) {
            $this->markLocked($credential, $now, 'idle');

            return SessionVerdict::Locked;
        }

        if ($now - $state['last_active_at'] >= self::ACTIVITY_RESOLUTION_SECONDS) {
            $this->guarded(fn (): int => $this->query()->where('credential_key', $credential['key'])->update(['last_active_at' => $now]));
        }

        return SessionVerdict::Active;
    }

    /** `$guard` is the one that signed in; the configured guard when a caller does not say. */
    public function signedIn(Request $request, ?string $guard = null): void
    {
        if (! $request->hasSession()) {
            return;
        }

        $guard ??= $this->primaryGuard();
        $session = $request->session();
        $previous = SessionStamp::read($session, $guard, $guard === $this->primaryGuard());
        $stamp = SessionStamp::start($session, $guard);

        // A fresh sign-in is a stronger proof than an unlock: whatever this guard held before,
        // for this account or another one, does not carry over.
        if ($previous !== null) {
            $this->guarded(fn (): int => $this->query()->where('credential_key', self::sessionKey($previous['key']))->delete());
        }

        $this->lockIfResumed($guard, $stamp);
    }

    public function lock(Request $request): void
    {
        $credential = $this->credential($request) ?? throw new RuntimeException('There is no signed-in token or session to lock.');
        $now = now()->getTimestamp();

        $this->state($credential, $now);
        $this->markLocked($credential, $now, 'request');
    }

    public function unlock(Request $request, Authenticatable $user, #[SensitiveParameter] string $password): SessionVerdict
    {
        return $this->release($request, $user, fn () => $this->confirmations->check($user, $password));
    }

    public function unlockWithCode(Request $request, Authenticatable $user, #[SensitiveParameter] string $code): SessionVerdict
    {
        return $this->release($request, $user, fn () => $this->confirmations->checkCode($user, $code));
    }

    public function status(Request $request): array
    {
        $credential = $this->credential($request);
        $idle = $this->idleMinutes($request->user());
        $absolute = $this->policy->limit(PolicySetting::SessionsAbsoluteLifetimeMinutes, $this->guardOf($request->user()));

        if ($credential === null) {
            return ['locked' => false, 'idle_lock_minutes' => $idle, 'locks_in' => null, 'expires_in' => null];
        }

        // Read without recording activity: asking whether the session is locked must not keep it open.
        $now = now()->getTimestamp();
        $state = $this->state($credential, $now);
        $locked = $state['locked_at'] !== null || ($idle !== null && $now - $state['last_active_at'] >= $idle * 60);

        return [
            'locked'            => $locked,
            'idle_lock_minutes' => $idle,
            'locks_in'          => $idle === null || $locked ? null : $state['last_active_at'] + $idle * 60 - $now,
            'expires_in'        => $absolute === null ? null : max(0, $state['started_at'] + $absolute * 60 - $now),
        ];
    }

    public function end(Request $request): void
    {
        $credential = $this->credential($request);

        if ($credential !== null) {
            $this->guarded(fn (): int => $this->query()->where('credential_key', $credential['key'])->delete());
        }
    }

    public function forget(Authenticatable $user): void
    {
        $this->guarded(fn (): int => $this->query()->where('account_key', $this->accountKey($user))->delete());
    }

    public function enforceTokenCap(Authenticatable $user): int
    {
        $max = $this->policy->limit(PolicySetting::SessionsMaxPerAccount, $this->guardOf($user));

        if ($max === null || ! method_exists($user, 'tokens')) {
            return 0;
        }

        $now = now()->getTimestamp();
        $tokens = array_values(array_filter($user->tokens()->get()->all(), fn (Model $token): bool => $this->isLive($token, $now)));
        $justIssued = $this->possiblyJustIssued($tokens);

        // Kept first, then most recently used; a token never used counts from when it was issued,
        // and a tie between numbered tokens keeps the higher one, which was issued later.
        usort($tokens, static fn (Model $a, Model $b): int => [in_array($b, $justIssued, true), self::usedAt($b), $b->getKey()] <=> [in_array($a, $justIssued, true), self::usedAt($a), $a->getKey()]);

        $evicted = array_values(array_filter(
            array_slice($tokens, $max),
            static fn (Model $token): bool => ! in_array($token, $justIssued, true),
        ));

        if ($evicted === []) {
            return 0;
        }

        $keys = array_map(static fn (Model $token): mixed => $token->getKey(), $evicted);
        array_map($this->revokeRefreshToken(...), $evicted);
        $user->tokens()->whereKey($keys)->delete();
        $this->guarded(fn (): int => $this->query()->whereIn('credential_key', array_map($this->tokenKey(...), $evicted))->delete());

        $this->events->dispatch(new TokensRevoked($user::class, (string) $user->getAuthIdentifier(), 'evicted'));

        return count($evicted);
    }

    public function enforceBrowserSessionCap(Authenticatable $user): int
    {
        $max = $this->policy->limit(PolicySetting::SessionsMaxPerAccount, $this->guardOf($user));

        // The sign-in under way writes its own row when the request ends, so keep one fewer.
        return $max === null ? 0 : $this->browserSessions->deleteOldestFor($user, max(0, $max - 1));
    }

    private static function tokenId(object $token): ?string
    {
        $id = $token instanceof Model ? $token->getKey() : ($token->oauth_access_token_id ?? null);

        return is_scalar($id) && (string) $id !== '' ? (string) $id : null;
    }

    private static function issuedAt(object $token): int
    {
        $created = $token instanceof Model ? $token->getAttribute('created_at') : ($token->created_at ?? null);

        return $created instanceof DateTimeInterface ? $created->getTimestamp() : now()->getTimestamp();
    }

    private static function usedAt(Model $token): int
    {
        $used = $token->getAttribute('last_used_at') ?? $token->getAttribute('created_at');

        return $used instanceof DateTimeInterface ? $used->getTimestamp() : 0;
    }

    private static function sessionKey(string $value): string
    {
        return hash('sha256', 'session|' . $value);
    }

    /**
     * A session resumed from the remember cookie has proved nothing since it ended, so it would
     * restart both clocks. It starts locked instead, when either clock is set.
     *
     * @param array{key: string, started_at: int} $stamp
     */
    private function lockIfResumed(string $guard, array $stamp): void
    {
        $instance = $this->auth->guard($guard);

        if (! $instance instanceof SessionGuard || ! $instance->viaRemember()) {
            return;
        }

        $user = $instance->user();

        if ($user === null) {
            return;
        }

        if ($this->idleMinutes($user, $guard) === null
            && $this->policy->limit(PolicySetting::SessionsAbsoluteLifetimeMinutes, $guard) === null) {
            return;
        }

        $credential = ['key' => self::sessionKey($stamp['key']), 'started_at' => $stamp['started_at'], 'user' => $user, 'token' => null];
        $this->state($credential, $stamp['started_at']);
        $this->markLocked($credential, $stamp['started_at'], 'remembered');
    }

    private function primaryGuard(): string
    {
        return (string) $this->config->get('laranail.authkit.guard', 'web');
    }

    /**
     * Unlock once the proof passes. Expiry is checked first, so a proof is never spent on a
     * credential that is already gone.
     *
     * @param Closure(): void $proof throws when the holder has not proven themselves
     */
    private function release(Request $request, Authenticatable $user, Closure $proof): SessionVerdict
    {
        $credential = $this->credential($request) ?? throw new RuntimeException('There is no signed-in token or session to unlock.');
        $now = now()->getTimestamp();

        if ($this->hasExpired($this->state($credential, $now), $now, $this->guardOf($credential['user']))) {
            $this->expire($request, $credential);

            return SessionVerdict::Expired;
        }

        // Throws when the proof fails: a wrong password counts toward account lockout, a wrong code
        // against the code budget.
        $proof();

        $this->guarded(fn (): int => $this->query()->where('credential_key', $credential['key'])->update(['locked_at' => null, 'last_active_at' => $now]));
        $this->events->dispatch(new SessionUnlocked($user::class, (string) $user->getAuthIdentifier()));

        return SessionVerdict::Active;
    }

    private function accountsMayLockAlone(): bool
    {
        return (bool) $this->config->get('laranail.authkit.sessions.idle_lock_by_account_alone', false);
    }

    /**
     * The idle lock for this account: the application's, or a shorter one the account chose.
     *
     * Read from the user attribute named in `sessions.idle_lock_attribute`, in minutes. Only ever
     * shorter: an account cannot stretch the window the application set. With no application window
     * it adds one only when `sessions.idle_lock_by_account_alone` says so.
     */
    /** The session guard holding the account; a token signs in on the primary one. */
    private function guardOf(?Authenticatable $user): string
    {
        return ($user === null ? null : $this->currentGuard->sessionGuardFor($user)) ?? $this->primaryGuard();
    }

    private function idleMinutes(?Authenticatable $user, ?string $guard = null): ?int
    {
        $idle = $this->policy->limit(PolicySetting::SessionsIdleLockMinutes, $guard ?? $this->guardOf($user));
        $attribute = $this->config->get('laranail.authkit.sessions.idle_lock_attribute');

        if ($user === null || ! is_string($attribute) || $attribute === '' || ($idle === null && ! $this->accountsMayLockAlone())) {
            return $idle;
        }

        $own = $user->{$attribute} ?? null;

        if (! is_numeric($own) || (int) $own <= 0) {
            return $idle;
        }

        // Unused rows are pruned after a day, so an account's own window cannot be longer than one.
        return min($idle ?? self::LONGEST_ACCOUNT_IDLE_MINUTES, (int) $own);
    }

    /**
     * The request's credential, or null when it was not signed in by a token or a session.
     *
     * @return array{key: string, started_at: int, user: Authenticatable, token: object|null}|null
     */
    private function credential(Request $request): ?array
    {
        $user = $request->user();

        if (! $user instanceof Authenticatable) {
            return null;
        }

        $token = method_exists($user, 'currentAccessToken') ? $user->currentAccessToken() : null;

        // Sanctum's token is a model; Passport's is not, and names its row in `oauth_access_token_id`.
        // A transient cookie token has neither and is the browser session's to lock.
        if (is_object($token) && self::tokenId($token) !== null) {
            return ['key' => $this->tokenKey($token), 'started_at' => self::issuedAt($token), 'user' => $user, 'token' => $token];
        }

        if (! $request->hasSession()) {
            return null;
        }

        $session = $request->session();
        $guard = $this->currentGuard->sessionGuardFor($user) ?? $this->primaryGuard();
        // Signed in without the Login event (Auth::setUser, or before this package was installed):
        // count from now, and keep the stamp so the count never restarts.
        $stamp = SessionStamp::read($session, $guard, $guard === $this->primaryGuard())
            ?? SessionStamp::start($session, $guard);

        return ['key' => self::sessionKey($stamp['key']), 'started_at' => $stamp['started_at'], 'user' => $user, 'token' => null, 'guard' => $guard];
    }

    /**
     * The credential's row, created on first sight.
     *
     * A new row counts both clocks from sign-in -- a token's issue, a browser's Login -- not from
     * now. So a token first used after the idle window is locked on that use, and a row that
     * `model:prune` removed comes back as locked as it would have been.
     *
     * @param array{key: string, started_at: int, user: Authenticatable, token: object|null} $credential
     *
     * @return array{started_at: int, last_active_at: int, locked_at: int|null}
     */
    private function state(array $credential, int $now): array
    {
        return $this->guarded(function () use ($credential, $now): array {
            $row = $this->query()->where('credential_key', $credential['key'])->first();

            if ($row === null) {
                // A concurrent first request may have inserted it; either row is the same row.
                $this->query()->insertOrIgnore([
                    'credential_key' => $credential['key'],
                    'account_key'    => $this->accountKey($credential['user']),
                    ...$this->accounts->morph($credential['user']),
                    'started_at'     => $credential['started_at'],
                    'last_active_at' => min($now, $credential['started_at']),
                    'locked_at'      => null,
                ]);

                $row = $this->query()->where('credential_key', $credential['key'])->first();
            }

            return [
                'started_at'     => (int) ($row->started_at ?? $credential['started_at']),
                'last_active_at' => (int) ($row->last_active_at ?? $now),
                'locked_at'      => isset($row->locked_at) ? (int) $row->locked_at : null,
            ];
        });
    }

    /** @param array{started_at: int, last_active_at: int, locked_at: int|null} $state */
    private function hasExpired(array $state, int $now, string $guard): bool
    {
        $absolute = $this->policy->limit(PolicySetting::SessionsAbsoluteLifetimeMinutes, $guard);

        return $absolute !== null && $now - $state['started_at'] >= $absolute * 60;
    }

    /** @param array{key: string, started_at: int, user: Authenticatable, token: object|null} $credential */
    private function markLocked(array $credential, int $now, string $reason): void
    {
        $this->guarded(fn (): int => $this->query()->where('credential_key', $credential['key'])->update(['locked_at' => $now]));

        $user = $credential['user'];
        $this->events->dispatch(new SessionLocked($user::class, (string) $user->getAuthIdentifier(), $reason));
    }

    /**
     * End a credential past its absolute lifetime: revoke the token, or sign the browser out.
     *
     * The browser is signed out through its guard rather than by clearing the session alone, so a
     * remember-me cookie cannot sign it straight back in and restart the clock.
     *
     * @param array{key: string, started_at: int, user: Authenticatable, token: object|null, guard?: string} $credential
     */
    private function expire(Request $request, array $credential): void
    {
        $this->guarded(fn (): int => $this->query()->where('credential_key', $credential['key'])->delete());
        $user = $credential['user'];

        if ($credential['token'] !== null) {
            $this->endToken($credential['token']);
            $this->events->dispatch(new TokensRevoked($user::class, (string) $user->getAuthIdentifier(), 'expired'));

            return;
        }

        $name = $credential['guard'] ?? $this->primaryGuard();
        $guard = $this->auth->guard($name);

        if ($guard instanceof StatefulGuard) {
            ($this->signOut)($request->session(), $name, $guard);
        }
    }

    /**
     * Whether a token is still a sign-in: not revoked, and not expired unless a refresh token can
     * still renew it.
     */
    private function isLive(Model $token, int $now): bool
    {
        if ($token->getAttribute('revoked')) {
            return false;
        }

        $expires = $token->getAttribute('expires_at');
        $expired = $expires instanceof DateTimeInterface && $expires->getTimestamp() <= $now;

        // Sanctum's own lifetime for every token, which it applies without writing `expires_at`.
        $lifetime = (int) $this->config->get('sanctum.expiration');

        if ($token instanceof PersonalAccessToken && $lifetime > 0) {
            $expired = $expired || self::issuedAt($token) + $lifetime * 60 <= $now;
        }

        if (! $expired) {
            return true;
        }

        $refresh = method_exists($token, 'refreshToken') ? $token->loadMissing('refreshToken')->getRelationValue('refreshToken') : null;

        if (! $refresh instanceof Model || $refresh->getAttribute('revoked')) {
            return false;
        }

        $until = $refresh->getAttribute('expires_at');

        return ! $until instanceof DateTimeInterface || $until->getTimestamp() > $now;
    }

    /**
     * The tokens that could be the one just issued, which the cap never evicts.
     *
     * Numbered tokens need no help: the latest has the highest id. A random id, as Passport's are,
     * says nothing about order, so every token of the newest second is kept; any excess goes at the
     * next sign-in.
     *
     * @param list<Model> $tokens
     *
     * @return list<Model>
     */
    private function possiblyJustIssued(array $tokens): array
    {
        if ($tokens === [] || $tokens[0]->getIncrementing()) {
            return [];
        }

        $newest = max(array_map(self::issuedAt(...), $tokens));

        return array_values(array_filter($tokens, static fn (Model $token): bool => self::issuedAt($token) === $newest));
    }

    private function tokenKey(object $token): string
    {
        $id = (string) self::tokenId($token);

        return $token instanceof Model ? hash('sha256', 'token|' . $token::class . '|' . $id) : self::namedTokenKey($id);
    }

    /** Passport: a token's refresh token too, or it issues a successor with a new lifetime. */
    private function revokeRefreshToken(object $token): void
    {
        if ($token instanceof Model && ! method_exists($token, 'refreshToken')) {
            return;
        }

        $refresh = $token instanceof Model ? $token->loadMissing('refreshToken')->getRelationValue('refreshToken') : ($token->refreshToken ?? null);

        if (is_object($refresh) && method_exists($refresh, 'revoke')) {
            $refresh->revoke();
        }
    }

    private function endToken(object $token): void
    {
        $this->revokeRefreshToken($token);

        if ($token instanceof Model) {
            $token->delete();
        } elseif (method_exists($token, 'revoke')) {
            $token->revoke();
        }
    }

    private function accountKey(Authenticatable $user): string
    {
        return $this->accounts->for($user, (string) $this->config->get('laranail.authkit.guard', 'web'));
    }

    /** A positive whole number of minutes (or tokens) from `sessions.*`, or null for off. */
    /**
     * Run a query, turning a missing table into an error that says what to do.
     *
     * Fails closed, as account lockout does: a route that must check whether a session is locked
     * does not answer as though it were unlocked because the check could not run.
     *
     * On PostgreSQL the query runs in a savepoint when a caller's transaction is open (account
     * deletion holds one), so the failed statement cannot abort that transaction before the table
     * check below has run.
     *
     * @template T
     *
     * @param Closure(): T $operation
     *
     * @return T
     */
    private function guarded(Closure $operation): mixed
    {
        try {
            return Savepoint::around($this->connection(), $operation);
        } catch (QueryException $exception) {
            try {
                $missing = ! $this->connection()->getSchemaBuilder()->hasTable($this->table());
            } catch (Throwable) {
                throw $exception;
            }

            if (! $missing) {
                throw $exception;
            }

            throw new RuntimeException(sprintf(
                'laranail/authkit keeps session state in [%s], which does not exist. Run php artisan migrate, or publish the laranail::authkit-session-migrations tag first.',
                $this->table(),
            ), previous: $exception);
        }
    }

    private function query(): Builder
    {
        return $this->connection()->table($this->table());
    }

    private function connection(): Connection
    {
        return $this->db->connection($this->config->get('laranail.authkit.sessions.connection'));
    }

    private function table(): string
    {
        return (string) $this->config->get('laranail.authkit.sessions.table', 'authkit_session_states');
    }
}
