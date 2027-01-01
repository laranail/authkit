<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use InvalidArgumentException;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Traits\Macroable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Traits\Conditionable;
use Illuminate\Contracts\Foundation\Application;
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

    public function features(string ...$features): self
    {
        // Fortify's copy was taken while the package registered, which has already happened.
        $this->app->make(Repository::class)->set('fortify.features', array_values($features));

        return $this->set('fortify.features', array_values($features));
    }

    public function api(bool $enabled = true): self
    {
        return $this->set('api.enabled', $enabled);
    }

    /** The user columns a sign-in identifier is looked up against. */
    public function loginWith(string ...$columns): self
    {
        return $this->set('login.identifiers', array_values($columns));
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
     * @param Closure(string): ?string $hook given after_login, after_logout and so on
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
     * @param Closure(\Illuminate\Contracts\Auth\Authenticatable, bool): bool $hook given the user and the shipped answer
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
     * Replace the limit on one endpoint; the names are the keys of `throttles` in the config file.
     *
     * @param Closure(\Illuminate\Http\Request): mixed $limit
     */
    public function limit(string $endpoint, Closure $limit): self
    {
        if (! $this->app->make(Repository::class)->has('laranail.authkit.throttles.' . $endpoint)) {
            throw new InvalidArgumentException(sprintf('AuthKit has no [%s] limiter.', $endpoint));
        }

        $name = 'laranail-authkit-' . str_replace('_', '-', $endpoint);

        // After the package has registered its own, which this one then replaces.
        $this->app->booted(fn () => $this->app->make(RateLimiter::class)->for($name, $limit));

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
