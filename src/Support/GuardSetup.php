<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use UnitEnum;
use BackedEnum;
use InvalidArgumentException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Traits\Macroable;
use Simtabi\Laranail\AuthKit\Enums\Table;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Support\Traits\Conditionable;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * One kind of user, described in one closure given to `AuthKit::configure()->registerGuard()`.
 *
 * Nothing is written until the closure returns, and nothing at all when the guard is refused.
 * Other packages add their own steps with `macro()` and `after()`.
 */
final class GuardSetup
{
    use Conditionable;
    use Macroable;

    /** @var class-string|null */
    private ?string $model = null;

    private ?string $provider = null;

    private ?string $resetTable = null;

    private ?int $rememberMinutes = null;

    private bool $primary = false;

    /** @var array<string, bool|int> */
    private array $policy = [];

    /** @var array<string, array{Table, string, ?string}> */
    private array $tables = [];

    /** @var array<string, list<int|string|UnitEnum>> */
    private array $gates = [];

    private string $roleAttribute = 'role';

    /** @var list<Closure(self): void> */
    private array $after = [];

    public function __construct(
        private readonly string $name,
        private readonly Repository $config,
    ) {}

    /** @param class-string $model an Eloquent model that can sign in */
    public function model(string $model): self
    {
        $this->model = $model;

        return $this;
    }

    /** The guard's plural name unless set. */
    public function provider(string $provider): self
    {
        $this->provider = $provider;

        return $this;
    }

    /** Gives the guard a password broker. Reset tokens are keyed by address, so each needs its own table. */
    public function resetTable(string $table): self
    {
        $this->resetTable = $table;

        return $this;
    }

    /**
     * Name one of AuthKit's tables. The name holds for the whole application; each guard's rows
     * stay apart inside it, and a second guard naming it differently is refused.
     */
    public function table(Table $table, string $name, ?string $connection = null): self
    {
        if ($connection !== null && $table === Table::TwoFactor) {
            $this->refuse('cannot move the two-factor columns off the model\'s own connection');
        }

        $this->tables[$table->value] = [$table, $name, $connection];

        return $this;
    }

    /** @return array<string, array{Table, string, ?string}> */
    public function tables(): array
    {
        return $this->tables;
    }

    /**
     * Which roles of this guard's users hold each ability. Anyone who is not exactly this guard's
     * model is denied, as is a user without one of the roles. An ability is declared once: one the
     * application or another guard already defines is refused rather than replaced.
     *
     * @param array<array-key, mixed> $abilities ability => the roles that hold it
     * @param string $roleAttribute the model attribute holding the user's role
     */
    public function gates(array $abilities, string $roleAttribute = 'role'): self
    {
        foreach ($abilities as $ability => $roles) {
            if (! is_string($ability) || $ability === '' || ! is_array($roles) || $roles === []) {
                $this->refuse('needs each gate as an ability name => the roles that hold it');
            }

            foreach ($roles as $role) {
                if (! is_string($role) && ! is_int($role) && ! $role instanceof UnitEnum) {
                    $this->refuse(sprintf('has a role in the [%s] gate that is not a string, an integer or an enum', $ability));
                }

                $this->gates[$ability][] = $role;
            }
        }

        $this->roleAttribute = $roleAttribute;

        return $this;
    }

    /** @return array<string, Closure(Authenticatable): bool> */
    public function gateDefinitions(): array
    {
        if ($this->gates === []) {
            return [];
        }

        $model = $this->modelClass();
        $attribute = $this->roleAttribute;

        if ($model === null) {
            $this->refuse('needs an Eloquent model before it can have gates');
        }

        $definitions = [];

        foreach ($this->gates as $ability => $allowed) {
            $definitions[$ability] = static function (Authenticatable $user) use ($model, $attribute, $allowed): bool {
                // The exact class: another guard's model may extend this one.
                if (! $user instanceof Model || $user::class !== $model) {
                    return false;
                }

                $role = $user->getAttribute($attribute);

                foreach ($allowed as $candidate) {
                    // Two enums must be the same case; a plain value matches an enum's value.
                    if ($role instanceof UnitEnum && $candidate instanceof UnitEnum
                        ? $role === $candidate
                        : ($role instanceof BackedEnum ? $role->value : $role) === ($candidate instanceof BackedEnum ? $candidate->value : $candidate)) {
                        return true;
                    }
                }

                return false;
            };
        }

        return $definitions;
    }

    public function rememberFor(int $minutes): self
    {
        $this->rememberMinutes = $minutes;

        return $this;
    }

    /** Whether this guard's users must hold a second factor, whatever the application asks of others. */
    public function requireTwoFactor(bool $required = true): self
    {
        $this->policy['two_factor.required'] = $required;

        return $this;
    }

    /** This guard's own idle lock and absolute lifetime. Null keeps the application's. */
    public function sessionTimeouts(?int $idleMinutes, ?int $absoluteMinutes): self
    {
        foreach (['sessions.idle_lock_minutes' => $idleMinutes, 'sessions.absolute_lifetime_minutes' => $absoluteMinutes] as $key => $minutes) {
            if ($minutes !== null && $minutes < 1) {
                $this->refuse('needs session timeouts of at least one minute, or null');
            }

            if ($minutes !== null) {
                $this->policy[$key] = $minutes;
            }
        }

        return $this;
    }

    /** What a new password of this guard needs. What is left null keeps the application's. */
    public function passwords(?int $minLength = null, ?int $maxLength = null, ?bool $checkBreached = null): self
    {
        if (($minLength !== null && $minLength < PasswordPolicy::MULTI_FACTOR_MINIMUM)
            || ($maxLength !== null && $maxLength < max($minLength ?? 0, PasswordPolicy::ACCEPTED_LENGTH))) {
            $this->refuse(sprintf(
                'needs a password minimum of at least %d and a maximum that accepts at least %d characters',
                PasswordPolicy::MULTI_FACTOR_MINIMUM,
                PasswordPolicy::ACCEPTED_LENGTH,
            ));
        }

        foreach (['min_length' => $minLength, 'max_length' => $maxLength, 'check_breached' => $checkBreached] as $key => $value) {
            if ($value !== null) {
                $this->policy['passwords.' . $key] = $value;
            }
        }

        return $this;
    }

    /** Failed sign-ins before this guard's accounts lock. Null minutes keeps the application's. */
    public function lockout(int $maxAttempts, ?int $minutes = null): self
    {
        // NIST SP 800-63B-4 3.2.2 allows no more than 100.
        if ($maxAttempts < 1 || $maxAttempts > 100 || ($minutes !== null && $minutes < 1)) {
            $this->refuse('needs a lockout of 1 to 100 attempts and, if timed, at least one minute');
        }

        $this->policy['lockout.max_attempts'] = $maxAttempts;

        if ($minutes !== null) {
            $this->policy['lockout.duration_minutes'] = $minutes;
        }

        return $this;
    }

    /** How many browsers and tokens one account of this guard may hold at once. */
    public function maxSessions(int $sessions): self
    {
        if ($sessions < 1) {
            $this->refuse('needs at least one session');
        }

        $this->policy['sessions.max_per_account'] = $sessions;

        return $this;
    }

    /** The guard AuthKit and Fortify sign people in on. */
    public function primary(): self
    {
        $this->primary = true;

        return $this;
    }

    /** @param Closure(self): void $step run once the guard is defined */
    public function after(Closure $step): self
    {
        $this->after[] = $step;

        return $this;
    }

    public function name(): string
    {
        return $this->name;
    }

    /** @return class-string|null the model given here, or the one the guard already signs in */
    public function modelClass(): ?string
    {
        return $this->model ?? $this->config->get('auth.providers.' . $this->providerName() . '.model');
    }

    public function providerName(): string
    {
        return $this->provider
            ?? $this->config->get('auth.guards.' . $this->name . '.provider')
            ?? str($this->name)->plural()->toString();
    }

    public function resetTableName(): ?string
    {
        return $this->resetTable;
    }

    public function define(): void
    {
        // Guard names end up in middleware strings, cookie names and throttle keys.
        if (preg_match('/^[A-Za-z][A-Za-z0-9_-]*$/', $this->name) !== 1) {
            $this->refuse('needs a name of letters, digits, hyphens and underscores');
        }

        $this->config->has('auth.guards.' . $this->name) ? $this->checkExisting() : $this->create();

        if ($this->rememberMinutes !== null) {
            $this->config->set('auth.guards.' . $this->name . '.remember', $this->rememberMinutes);
        }

        foreach ($this->policy as $key => $value) {
            $this->config->set('laranail.authkit.guard_policies.' . $this->name . '.' . $key, $value);
        }

        if ($this->primary) {
            // Fortify's copy was taken while the package registered.
            $this->config->set('fortify.guard', $this->name);
            $this->config->set('laranail.authkit.guard', $this->name);
        }

        foreach ($this->after as $step) {
            $step($this);
        }
    }

    private function checkExisting(): void
    {
        $provider = $this->config->get('auth.guards.' . $this->name . '.provider');
        $model = $this->config->get('auth.providers.' . $provider . '.model');

        if (($this->provider !== null && $this->provider !== $provider) || ($this->model !== null && $this->model !== $model)) {
            $this->refuse('is already defined with another provider or model');
        }

        $this->defineBroker((string) $provider);
    }

    private function create(): void
    {
        $model = $this->model;
        $provider = $this->providerName();

        if ($model === null || ! is_subclass_of($model, Model::class) || ! is_subclass_of($model, Authenticatable::class)) {
            $this->refuse('needs model(): an Eloquent model that can sign in');
        }

        if ($this->config->has('auth.providers.' . $provider)) {
            $this->refuse(sprintf('would take over the [%s] provider', $provider));
        }

        if (in_array($model, array_column((array) $this->config->get('auth.providers', []), 'model'), true)) {
            $this->refuse(sprintf('would sign in [%s], which another provider already does', $model));
        }

        // The broker first: it is the other thing that can refuse.
        $this->defineBroker($provider);
        $this->config->set('auth.providers.' . $provider, ['driver' => 'eloquent', 'model' => $model]);
        $this->config->set('auth.guards.' . $this->name, ['driver' => 'session', 'provider' => $provider]);
    }

    private function defineBroker(string $provider): void
    {
        if ($this->resetTable === null) {
            return;
        }

        foreach ((array) $this->config->get('auth.passwords', []) as $name => $broker) {
            if (($broker['table'] ?? null) === $this->resetTable && $name !== $provider) {
                $this->refuse(sprintf('would share the [%s] reset table with the [%s] broker', $this->resetTable, $name));
            }
        }

        $this->config->set('auth.passwords.' . $provider, ['provider' => $provider, 'table' => $this->resetTable, 'expire' => 60, 'throttle' => 60]);
    }

    private function refuse(string $why): never
    {
        throw new InvalidArgumentException(sprintf('laranail/authkit: the [%s] guard %s.', $this->name, $why));
    }
}
