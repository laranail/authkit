<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use InvalidArgumentException;
use Illuminate\Log\LogManager;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Traits\Macroable;
use Simtabi\Laranail\AuthKit\Enums\Table;
use Illuminate\Notifications\Notification;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Simtabi\Laranail\AuthKit\Enums\Feature;
use Illuminate\Support\Traits\Conditionable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Foundation\Application;
use Simtabi\Laranail\AuthKit\Enums\RedirectTarget;
use Simtabi\Laranail\AuthKit\Enums\LoginIdentifier;
use Simtabi\Laranail\AuthKit\Enums\ThrottledEndpoint;
use Illuminate\Notifications\Events\NotificationSending;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;
use Simtabi\Laranail\AuthKit\Support\Hooks\HookedAccountStatus;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;
use Simtabi\Laranail\AuthKit\Support\Hooks\HookedRegistrationPolicy;

/**
 * One chain that declares what AuthKit does in an application, from a provider's `register()`.
 *
 * Every method takes effect at once and writes the real config, container, event dispatcher or
 * rate limiter, so there is nothing to finish the chain with and no second registry to disagree
 * with what those already hold. Other packages add their own steps with `macro()`.
 */
final class AuthKitBuilder
{
    use Conditionable;
    use Macroable;

    public const BOOTED = 'laranail.authkit.booted';

    public const REDIRECTS = 'laranail.authkit.hooks.redirects';

    public const PASSWORD_RULES = 'laranail.authkit.hooks.password_rules';

    private const CONTRACTS = 'Simtabi\\Laranail\\AuthKit\\Contracts\\';

    public function __construct(private readonly Application $app) {}

    /** Any key of `config/laranail/authkit.php`, without the `laranail.authkit.` prefix. */
    public function set(string $key, mixed $value): self
    {
        $config = $this->app->make(Repository::class);

        // `redirects.*` ships no defaults in the file; each is read with its own default.
        if (! $config->has('laranail.authkit.' . $key) && ! str_starts_with($key, 'redirects.')) {
            throw new InvalidArgumentException(sprintf('laranail.authkit has no [%s] setting.', $key));
        }

        if ($value instanceof Closure) {
            throw new InvalidArgumentException(sprintf('A closure in [%s] would break config:cache. Use one of the hook methods.', $key));
        }

        $config->set('laranail.authkit.' . $key, $value);

        return $this;
    }

    public function features(Feature ...$features): self
    {
        $values = array_values(array_map(static fn (Feature $feature): string => $feature->value, $features));

        // Fortify's copy was taken while the package registered, which has already happened.
        $this->app->make(Repository::class)->set('fortify.features', $values);

        return $this->set('fortify.features', $values);
    }

    /** The guard AuthKit signs people in on. Define it first, here or in config/auth.php. */
    public function guard(string $name): self
    {
        $config = $this->app->make(Repository::class);

        if (! $config->has('auth.guards.' . $name)) {
            throw new InvalidArgumentException(sprintf('There is no [%s] guard.', $name));
        }

        // Fortify's copy was taken while the package registered.
        $config->set('fortify.guard', $name);

        return $this->set('guard', $name);
    }

    /**
     * A second session guard over its own user model, with its own password broker when given a table.
     * Reset tokens are keyed by email address, so two brokers may never share one table.
     *
     * @param class-string<Authenticatable> $model
     */
    public function addGuard(string $name, string $model, ?string $resetTable = null): self
    {
        $config = $this->app->make(Repository::class);

        if ($config->has('auth.guards.' . $name) || $config->has('auth.providers.' . $name)) {
            throw new InvalidArgumentException(sprintf('The [%s] guard or provider is already defined.', $name));
        }

        if ($resetTable !== null) {
            $taken = array_column((array) $config->get('auth.passwords', []), 'table');

            if ($config->has('auth.passwords.' . $name) || in_array($resetTable, $taken, true)) {
                throw new InvalidArgumentException(sprintf('The [%s] broker or its table [%s] is already in use.', $name, $resetTable));
            }

            $config->set('auth.passwords.' . $name, ['provider' => $name, 'table' => $resetTable, 'expire' => 60, 'throttle' => 60]);
        }

        $config->set('auth.providers.' . $name, ['driver' => 'eloquent', 'model' => $model]);
        $config->set('auth.guards.' . $name, ['driver' => 'session', 'provider' => $name]);

        return $this;
    }

    /** @param class-string<Authenticatable> $model */
    public function userModel(string $model): self
    {
        return $this->set('user_model', $model);
    }

    /** Set before the first migrate: an existing table is not renamed. */
    public function table(Table $table, string $name, ?string $connection = null): self
    {
        if ($connection !== null) {
            if ($table === Table::TwoFactor) {
                throw new InvalidArgumentException('The two-factor columns live on the model\'s own connection.');
            }

            $this->set($table->value . '.connection', $connection);
        }

        return $this->set($table->value . '.table', $name);
    }

    public function withoutMigrations(): self
    {
        return $this->set('run_migrations', false);
    }

    /** Null minutes locks until somebody unlocks the account. */
    public function lockout(int $maxAttempts, ?int $minutes = null): self
    {
        return $this->set('lockout.enabled', true)
            ->set('lockout.max_attempts', $maxAttempts)
            ->set('lockout.duration_minutes', $minutes);
    }

    public function securityNotices(bool $enabled = true): self
    {
        return $this->set('security_notices.enabled', $enabled);
    }

    /**
     * Write every AuthKit event to a log channel: its name and who it concerns, nothing else of
     * its payload, which can hold addresses.
     */
    public function logEvents(?string $channel = null): self
    {
        $app = $this->app;

        $app->make(Dispatcher::class)->listen(
            'Simtabi\\Laranail\\AuthKit\\Events\\*',
            static function (string $name, array $payload) use ($app, $channel): void {
                $app->make(LogManager::class)->channel($channel)->info(
                    'authkit.' . class_basename($name),
                    array_intersect_key(get_object_vars($payload[0]), array_flip(['userType', 'userId', 'guard', 'operation'])),
                );
            },
        );

        return $this;
    }

    /**
     * Asked before each AuthKit notification is sent; return false to stop it, for instance to
     * deliver it another way. Stopping a one-time code or a verification link leaves the person
     * without it unless the hook sends it.
     *
     * @param Closure(object, Notification): bool $hook
     */
    public function notificationsUsing(Closure $hook): self
    {
        $this->app->make(Dispatcher::class)->listen(
            NotificationSending::class,
            static fn (NotificationSending $event): ?bool => str_starts_with($event->notification::class, 'Simtabi\\Laranail\\AuthKit\\Notifications\\')
                && $hook($event->notifiable, $event->notification) === false ? false : null,
        );

        return $this;
    }

    public function api(bool $enabled = true): self
    {
        return $this->set('api.enabled', $enabled);
    }

    /** A string names a column of the application's own; the shipped ones are the enum. */
    public function loginWith(LoginIdentifier|string ...$identifiers): self
    {
        return $this->set('login.identifiers', array_values(array_map(
            static fn (LoginIdentifier|string $identifier): string => $identifier instanceof LoginIdentifier ? $identifier->value : $identifier,
            $identifiers,
        )));
    }

    public function redirectTo(RedirectTarget $target, string $path): self
    {
        return $this->set('redirects.' . $target->value, $path);
    }

    public function requireTwoFactor(bool $required = true): self
    {
        return $this->set('two_factor.required', $required);
    }

    /** Null leaves that limit off. */
    public function sessionTimeouts(?int $idleMinutes, ?int $absoluteMinutes): self
    {
        return $this->set('sessions.idle_lock_minutes', $idleMinutes)
            ->set('sessions.absolute_lifetime_minutes', $absoluteMinutes);
    }

    /**
     * Where a sign-in, sign-out and the rest land. Return null to keep the usual target.
     *
     * @param Closure(RedirectTarget): ?string $hook
     */
    public function redirectUsing(Closure $hook): self
    {
        $this->app->instance(self::REDIRECTS, $hook);

        return $this;
    }

    /**
     * @param Closure(\Simtabi\Laranail\AuthKit\Enums\RegistrationPath, ?string, bool): bool $hook given the path, the
     *                                                                                             address and the shipped answer
     */
    public function registrationAllowedWhen(Closure $hook): self
    {
        return $this->decorate(
            RegistrationPolicyInterface::class,
            static fn (RegistrationPolicyInterface $inner): RegistrationPolicyInterface => new HookedRegistrationPolicy($inner, $hook),
        );
    }

    /**
     * Who may sign in and stay signed in.
     *
     * @param Closure(Authenticatable, bool): bool $hook given the user and the shipped answer
     */
    public function accountActiveWhen(Closure $hook): self
    {
        return $this->decorate(
            AccountStatusInterface::class,
            static fn (AccountStatusInterface $inner): AccountStatusInterface => new HookedAccountStatus($inner, $hook),
        );
    }

    /** @param Closure(list<mixed>): array<mixed> $hook given the policy's rules for a new password */
    public function passwordRules(Closure $hook): self
    {
        $this->app->instance(self::PASSWORD_RULES, $hook);

        return $this;
    }

    /**
     * Replace the limit on one endpoint.
     *
     * @param Closure(\Illuminate\Http\Request): mixed $limit
     */
    public function limit(ThrottledEndpoint $endpoint, Closure $limit): self
    {
        // After the package has registered its own, which this one then replaces.
        $this->app->booted(fn () => $this->app->make(RateLimiter::class)->for($endpoint->limiter(), $limit));

        return $this;
    }

    /** @param Closure|class-string $listener */
    public function on(string $event, Closure|string $listener): self
    {
        if (! class_exists($event)) {
            throw new InvalidArgumentException(sprintf('[%s] is not an event class.', $event));
        }

        $this->app->make(Dispatcher::class)->listen($event, $listener);

        return $this;
    }

    /**
     * Use another implementation of one of AuthKit's contracts. It takes on that contract's guarantees.
     *
     * @param class-string $contract
     * @param Closure|class-string $concrete a closure is given the application
     */
    public function replace(string $contract, Closure|string $concrete): self
    {
        $this->assertContract($contract);

        // A registry that collects registrations stays one instance.
        $this->app->bind($contract, $concrete, $this->app->isShared($contract));

        return $this;
    }

    /**
     * Wrap a contract, keeping the shipped behaviour available inside the wrapper.
     *
     * @param class-string $contract
     * @param Closure $wrap given the current implementation and the application
     */
    public function decorate(string $contract, Closure $wrap): self
    {
        $this->assertContract($contract);
        $this->app->extend($contract, $wrap);

        return $this;
    }

    private function assertContract(string $contract): void
    {
        if (! str_starts_with($contract, self::CONTRACTS) || ! interface_exists($contract)) {
            throw new InvalidArgumentException(sprintf('[%s] is not an AuthKit contract.', $contract));
        }
    }
}
