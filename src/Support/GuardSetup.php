<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use InvalidArgumentException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Traits\Macroable;
use Simtabi\Laranail\AuthKit\Enums\Table;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Support\Traits\Conditionable;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * One kind of user, described in one closure given to `AuthKit::configure()->registersImplementation()`.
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

    /** @var array<string, array{Table, string, ?string}> */
    private array $tables = [];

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

    public function rememberFor(int $minutes): self
    {
        $this->rememberMinutes = $minutes;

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
        $this->config->has('auth.guards.' . $this->name) ? $this->checkExisting() : $this->create();

        if ($this->rememberMinutes !== null) {
            $this->config->set('auth.guards.' . $this->name . '.remember', $this->rememberMinutes);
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
