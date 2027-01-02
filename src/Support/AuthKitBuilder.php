<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use LogicException;
use SensitiveParameter;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Illuminate\Log\LogManager;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Traits\Macroable;
use Simtabi\Laranail\AuthKit\Enums\Table;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Notifications\Notification;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Simtabi\Laranail\AuthKit\Enums\Feature;
use Illuminate\Support\Traits\Conditionable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Foundation\Application;
use Simtabi\Laranail\AuthKit\Enums\RedirectTarget;
use Simtabi\Laranail\AuthKit\Enums\LoginIdentifier;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\AuthKit\Enums\ThrottledEndpoint;
use Illuminate\Notifications\Events\NotificationSending;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;
use Simtabi\Laranail\AuthKit\Support\Hooks\HookedAccountStatus;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelInterface;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;
use Simtabi\Laranail\AuthKit\Support\Hooks\HookedRegistrationPolicy;
use Simtabi\Laranail\AuthKit\Contracts\IdentityProviderRegistryInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelRegistryInterface;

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

    public const TABLES = 'laranail.authkit.hooks.guard_tables';

    public const GATES = 'laranail.authkit.hooks.guard_gates';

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

    /** Picks an already defined guard as the one AuthKit signs people in on. */
    public function guard(string $name): self
    {
        if (! $this->app->make(Repository::class)->has('auth.guards.' . $name)) {
            throw new InvalidArgumentException(sprintf('There is no [%s] guard.', $name));
        }

        return $this->registerGuard($name, static fn (GuardSetup $guard): GuardSetup => $guard->primary());
    }

    /**
     * One call registers one whole kind of user: its guard, model, password broker and tables.
     *
     * @param Closure(GuardSetup): mixed $setup
     */
    public function registerGuard(string $guard, Closure $setup): self
    {
        $implementation = new GuardSetup($guard, $this->app->make(Repository::class));
        $setup($implementation);

        $claimed = $this->app->bound(self::TABLES) ? $this->app->make(self::TABLES) : [];

        // Checked before anything is written: table names are application-wide, so two kinds of
        // user naming one table differently would leave whichever came last in charge of both.
        foreach ($implementation->tables() as $section => [$table, $name]) {
            if (isset($claimed[$section]) && $claimed[$section] !== $name) {
                throw new InvalidArgumentException(sprintf('The [%s] table is already named [%s]; [%s] cannot rename it.', $section, $claimed[$section], $guard));
            }
        }

        $definitions = $implementation->gateDefinitions();
        /** @var list<string> $abilities */
        $abilities = $this->app->bound(self::GATES) ? $this->app->make(self::GATES) : [];
        $repeated = array_intersect(array_keys($definitions), $abilities);

        if ($repeated !== []) {
            throw new InvalidArgumentException(sprintf('The [%s] ability is already declared by another guard; [%s] cannot declare it again.', reset($repeated), $guard));
        }

        $implementation->define();
        $this->defineGates($definitions);
        $this->app->instance(self::GATES, [...$abilities, ...array_keys($definitions)]);

        foreach ($implementation->tables() as $section => [$table, $name, $connection]) {
            $this->table($table, $name, $connection);
            $claimed[$section] = $name;
        }

        $this->app->instance(self::TABLES, $claimed);

        return $this;
    }

    /**
     * Deliver one-time codes for a method yourself, by SMS for instance.
     *
     * @param Closure|class-string<OneTimeCodeChannelInterface> $channel
     */
    public function oneTimeCodeChannel(TwoFactorMethod $method, Closure|string $channel): self
    {
        $name = (string) $this->app->make(Repository::class)->get(
            'laranail.authkit.two_factor.channels.' . $method->value,
            $method === TwoFactorMethod::SMS ? 'sms' : 'mail',
        );

        return $this->afterBoot(OneTimeCodeChannelRegistryInterface::class, fn (OneTimeCodeChannelRegistryInterface $registry) => $registry->register($name, $this->build($channel, OneTimeCodeChannelInterface::class)));
    }

    /** A social or enterprise identity provider. */
    public function identityProvider(IdentityProvider $provider): self
    {
        return $this->afterBoot(IdentityProviderRegistryInterface::class, static fn (IdentityProviderRegistryInterface $registry) => $registry->register($provider));
    }

    /**
     * Register a token backend and issue with it.
     *
     * @param Closure|class-string<TokenIssuerInterface> $issuer
     */
    public function tokenIssuer(string $driver, Closure|string $issuer): self
    {
        $this->afterBoot(TokenIssuerRegistryInterface::class, fn (TokenIssuerRegistryInterface $registry) => $registry->register($driver, $this->build($issuer, TokenIssuerInterface::class)));

        return $this->set('tokens.driver', $driver);
    }

    /** Sign in with an emailed or texted code. */
    public function passwordless(bool $email = true, bool $sms = false): self
    {
        return $this->set('passwordless.enabled', true)
            ->set('passwordless.channels.email', $email)
            ->set('passwordless.channels.sms', $sms);
    }

    /** Null keys keep the configured ones. */
    public function turnstile(?string $siteKey = null, #[SensitiveParameter] ?string $secretKey = null): self
    {
        if ($siteKey !== null) {
            $this->set('turnstile.site_key', $siteKey);
        }

        if ($secretKey !== null) {
            $this->set('turnstile.secret_key', $secretKey);
        }

        return $this->set('turnstile.enabled', true);
    }

    public function suspiciousLogin(bool $notify = true, ?int $threshold = null): self
    {
        if ($threshold !== null) {
            $this->set('suspicious_login.threshold', $threshold);
        }

        return $this->set('suspicious_login.enabled', true)->set('suspicious_login.notify', $notify);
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

    /** @param Closure(Signup): mixed $declare the extra sign-up questions and what follows them */
    public function signup(Closure $declare): self
    {
        $declare($this->app->make(Signup::class));

        return $this;
    }

    /** @param Closure(Onboarding): mixed $declare the steps a new account goes through */
    public function onboarding(Closure $declare): self
    {
        $declare($this->app->make(Onboarding::class));

        return $this;
    }

    /** @param Closure(Authenticatable): mixed $collect this account's records, for its data export */
    public function exportData(string $section, Closure $collect): self
    {
        $this->app->make(AccountData::class)->section($section, $collect);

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
     * @param Closure(RegistrationPath, ?string, bool): bool $hook given the path, the
     *                                                             address and the shipped answer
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
     * @param Closure(Request): mixed $limit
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

    /**
     * Defined once every provider has booted, so an ability the application defines itself is seen
     * and refused instead of one silently replacing the other.
     *
     * @param array<string, Closure> $definitions
     */
    private function defineGates(array $definitions): void
    {
        if ($definitions === []) {
            return;
        }

        $this->app->booted(function () use ($definitions): void {
            $gate = $this->app->make(Gate::class);

            foreach ($definitions as $ability => $definition) {
                if ($gate->has($ability)) {
                    throw new LogicException(sprintf('laranail/authkit: the [%s] ability is already defined by the application.', $ability));
                }

                $gate->define($ability, $definition);
            }
        });
    }

    /** A registry is filled once the package has registered its own, so the application's entry wins. */
    private function afterBoot(string $registry, Closure $register): self
    {
        $this->app->booted(fn () => $register($this->app->make($registry)));

        return $this;
    }

    /**
     * @template T of object
     *
     * @param Closure|class-string<T> $concrete
     * @param class-string<T> $contract
     *
     * @return T
     */
    private function build(Closure|string $concrete, string $contract): object
    {
        $built = $concrete instanceof Closure ? $concrete($this->app) : $this->app->make($concrete);

        if (! $built instanceof $contract) {
            throw new InvalidArgumentException(sprintf('[%s] was not given.', $contract));
        }

        return $built;
    }

    private function assertContract(string $contract): void
    {
        if (! str_starts_with($contract, self::CONTRACTS) || ! interface_exists($contract)) {
            throw new InvalidArgumentException(sprintf('[%s] is not an AuthKit contract.', $contract));
        }
    }
}
