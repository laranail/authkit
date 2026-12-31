<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Throwable;
use Illuminate\Http\Request;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\DatabaseManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Contracts\Encryption\DecryptException;

/**
 * Decides which account a browser session row belongs to.
 *
 * Laravel's `sessions` table stores only a numeric `user_id`, so two authenticatable populations that
 * share a primary key -- two models, or two guards over different tables -- look identical there.
 * The session payload already carries the guard that wrote it (`login_<guard>_<hash>`), and authkit
 * also stamps an account key on sign-in. Both name the owner population, not just the id.
 *
 * Standard Laravel database sessions keep working without a schema change: rows written before the
 * stamp existed are identified from their guard login key. A row whose owner cannot be identified is
 * treated as the primary model only when the application configures a single authenticatable model;
 * in a multi-population application it fails closed rather than leaking into another population.
 */
final class SessionOwner
{
    /** Session attribute written at sign-in with the account key and the guard that wrote it. */
    public const string SESSION_KEY = 'laranail_authkit_session_owner';

    /** A SessionGuard login key: `login_<guard>_<sha1(SessionGuard::class)>`. */
    private const string LOGIN_KEY = '/^login_(.+)_([a-f0-9]{40})$/';

    public function __construct(
        private readonly Repository $config,
        private readonly AccountKey $accounts,
        private readonly DatabaseManager $db,
        private readonly Encrypter $encrypter,
    ) {}

    /** Record the owner namespace in the session behind the sign-in that just happened. */
    public function remember(Request $request, Authenticatable $user, string $guard): void
    {
        if (! $request->hasSession()) {
            return;
        }

        $request->session()->put(self::SESSION_KEY, [
            'key'   => $this->accounts->for($user, $guard),
            'guard' => $guard,
        ]);
    }

    /** Whether a `sessions` row belongs to this user's authenticatable population. */
    public function owns(Authenticatable $user, object $session): bool
    {
        $payload = $this->payload($session);

        if ($payload === null) {
            return $this->legacyMatches($user);
        }

        // The stamp names only the latest sign-in: a browser signed into two populations is found
        // by the other one through its guard login key.
        $owner = $payload[self::SESSION_KEY] ?? null;
        $stamped = is_array($owner) && is_string($owner['key'] ?? null) && $owner['key'] !== '';

        if ($stamped) {
            $guard = is_string($owner['guard'] ?? null) && $owner['guard'] !== ''
                ? $owner['guard']
                : $this->defaultGuard();

            if (hash_equals($owner['key'], $this->accounts->for($user, $guard))) {
                return true;
            }
        }

        $login = $this->loginOwnerMatches($payload, $user);

        if ($login !== null) {
            return $login;
        }

        if ($stamped) {
            return false;
        }

        if ($this->stateMatches($payload, $user)) {
            return true;
        }

        return $this->legacyMatches($user);
    }

    /**
     * Compare the guard login keys Laravel writes into the session payload with the user's population.
     *
     * Returns null when the payload holds no SessionGuard login key, true when one names the user's
     * model/table, and false when one names the same id under another population.
     *
     * @param array<array-key, mixed> $payload
     */
    private function loginOwnerMatches(array $payload, Authenticatable $user): ?bool
    {
        $found = false;

        foreach ($payload as $key => $value) {
            if (! is_string($key) || preg_match(self::LOGIN_KEY, $key, $matches) !== 1) {
                continue;
            }

            $found = true;

            if ($value === null || (string) $value !== (string) $user->getAuthIdentifier()) {
                continue;
            }

            if ($this->guardMatchesUser($matches[1], $user)) {
                return true;
            }
        }

        return $found ? false : null;
    }

    /** Whether the guard's configured provider serves the same Eloquent population as the user. */
    private function guardMatchesUser(string $guard, Authenticatable $user): bool
    {
        $provider = $this->config->get("auth.guards.{$guard}.provider");
        $providerName = is_string($provider) && $provider !== '' ? $provider : $guard;
        $config = $this->config->get("auth.providers.{$providerName}");

        if (! is_array($config)) {
            return false;
        }

        $driver = $config['driver'] ?? null;
        $model = $config['model'] ?? null;

        if ($driver === 'eloquent' || is_string($model)) {
            if (! is_string($model) || ! is_a($model, Model::class, true)) {
                return false;
            }

            try {
                $providerModel = new $model;
            } catch (Throwable) {
                return false;
            }

            if ($user instanceof Model) {
                return $this->samePopulation($providerModel, $user);
            }

            return $user::class === $model && $guard === $this->defaultGuard();
        }

        if ($driver === 'database') {
            $table = is_string($config['table'] ?? null) ? $config['table'] : $providerName;
            $connection = is_string($config['connection'] ?? null)
                ? $config['connection']
                : (string) $this->config->get('database.default');

            if ($user instanceof Model) {
                return $user->getConnection()->getName() === $connection && $user->getTable() === $table;
            }

            return $guard === $this->defaultGuard();
        }

        return false;
    }

    /**
     * Fall back to the account key SessionStates records, for sessions signed in without the stamp.
     *
     * @param array<array-key, mixed> $payload
     */
    private function stateMatches(array $payload, Authenticatable $user): bool
    {
        foreach ($payload as $key => $value) {
            if (is_string($key) && ($key === SessionStamp::KEY || str_starts_with($key, SessionStamp::KEY . ':'))
                && $this->stampMatches($value, $user)) {
                return true;
            }
        }

        return false;
    }

    private function stampMatches(mixed $value, Authenticatable $user): bool
    {
        $stamp = SessionStamp::parse($value);

        if ($stamp === null) {
            return false;
        }

        $credential = hash('sha256', 'session|' . $stamp['key']);

        try {
            $account = $this->db
                ->connection($this->config->get('laranail.authkit.sessions.connection'))
                ->table((string) $this->config->get('laranail.authkit.sessions.table', 'authkit_session_states'))
                ->where('credential_key', $credential)
                ->value('account_key');
        } catch (Throwable) {
            return false;
        }

        return is_string($account)
            && hash_equals($account, $this->accounts->for($user, $this->defaultGuard()));
    }

    /**
     * Rows with no owner metadata (a seeded/legacy row, or a guard that writes no login key).
     *
     * Safe to attribute to the primary model only when there is no second population to confuse it
     * with. A multi-model application fails closed for such rows instead of showing another model's
     * session; rows written by Laravel's database session handler carry their guard login key.
     */
    private function legacyMatches(Authenticatable $user): bool
    {
        if (! $user instanceof Model) {
            return false;
        }

        $primary = $this->primaryModel();

        if ($primary === null || ! $this->samePopulation($primary, $user)) {
            return false;
        }

        return count($this->configuredPopulations()) <= 1;
    }

    private function primaryModel(): ?Model
    {
        $configured = $this->config->get('laranail.authkit.user_model');

        if (is_string($configured) && $configured !== '') {
            return $this->modelFromClass($configured);
        }

        $guard = $this->defaultGuard();
        $provider = $this->config->get("auth.guards.{$guard}.provider", $guard);
        $providerName = is_string($provider) && $provider !== '' ? $provider : $guard;
        $config = $this->config->get("auth.providers.{$providerName}");

        if (! is_array($config)) {
            return null;
        }

        $model = $config['model'] ?? null;

        return is_string($model) ? $this->modelFromClass($model) : null;
    }

    /** @return list<string> */
    private function configuredPopulations(): array
    {
        $populations = [];
        $configured = $this->config->get('laranail.authkit.user_model');

        if (is_string($configured) && $configured !== '') {
            $model = $this->modelFromClass($configured);
            if ($model !== null) {
                $populations[] = $this->populationKey($model);
            }
        }

        $providers = $this->config->get('auth.providers', []);

        if (! is_array($providers)) {
            return array_values(array_unique($populations));
        }

        foreach ($providers as $name => $provider) {
            if (! is_array($provider)) {
                continue;
            }

            $model = $provider['model'] ?? null;

            if (is_string($model) && ($modelInstance = $this->modelFromClass($model)) !== null) {
                $populations[] = $this->populationKey($modelInstance);
            } elseif (($provider['driver'] ?? null) === 'database') {
                $table = is_string($provider['table'] ?? null) ? $provider['table'] : (string) $name;
                $connection = is_string($provider['connection'] ?? null)
                    ? $provider['connection']
                    : (string) $this->config->get('database.default');
                $populations[] = 'database|' . $connection . '|' . $table;
            }
        }

        return array_values(array_unique($populations));
    }

    private function modelFromClass(string $class): ?Model
    {
        if (! is_a($class, Model::class, true)) {
            return null;
        }

        try {
            return new $class;
        } catch (Throwable) {
            return null;
        }
    }

    private function samePopulation(Model $a, Model $b): bool
    {
        return $a->getConnection()->getName() === $b->getConnection()->getName()
            && $a->getTable() === $b->getTable()
            && $a->getKeyName() === $b->getKeyName();
    }

    private function populationKey(Model $model): string
    {
        return $model->getConnection()->getName() . '|' . $model->getTable() . '|' . $model->getKeyName();
    }

    /** @return array<array-key, mixed>|null */
    private function payload(object $session): ?array
    {
        $raw = $session->payload ?? null;

        if (! is_string($raw) || $raw === '') {
            return null;
        }

        $decoded = base64_decode($raw, true);

        if ($decoded === false) {
            $decoded = $raw;
        }

        if ((bool) $this->config->get('session.encrypt', false)) {
            try {
                $decoded = $this->encrypter->decrypt($decoded);
            } catch (DecryptException) {
                return null;
            }
        }

        $data = $this->config->get('session.serialization', 'php') === 'json'
            ? json_decode($decoded, true)
            : @unserialize($decoded, ['allowed_classes' => false]);

        return is_array($data) ? $data : null;
    }

    private function defaultGuard(): string
    {
        $guard = $this->config->get('laranail.authkit.guard', 'web');

        return is_string($guard) && $guard !== '' ? $guard : 'web';
    }
}
