<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use RuntimeException;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\ValidationRule;
use Simtabi\Laranail\AuthKit\Rules\PasswordNotReused;
use Simtabi\Laranail\PasswordHistory\Rules\UnusedPassword;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordHistoryInterface;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordStateStore;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordHistoryStore;
use Simtabi\Laranail\PasswordHistory\Contracts\PasswordHistoryTimeline;

/**
 * `passwords.history`, kept by laranail/password-history.
 *
 * That package is suggested, not required: its classes are only named here until history is on,
 * and a missing package is reported when it is first needed, as `settings.store` does for
 * laranail/settings. How many passwords are remembered is password-history's own `keep`.
 */
final readonly class PasswordHistory implements PasswordHistoryInterface
{
    /** Bounds the times asked of a store whose `keep` is misconfigured; the store holds `keep` rows. */
    private const int MOST_CHANGES = 100;

    public function __construct(
        private Container $container,
        private Repository $config,
        private ChosenPasswordsInterface $chosenPasswords,
        private PasswordNormalizerInterface $passwords,
    ) {}

    public function rule(Authenticatable $user): ?ValidationRule
    {
        if (! $this->enabled()) {
            return null;
        }

        $this->store();

        return new PasswordNotReused($user, $this->passwords);
    }

    public function outgoing(Authenticatable $user): ?string
    {
        if (! $this->enabled()) {
            return null;
        }

        $hash = $user->getAuthPassword();

        if (! is_string($hash) || $hash === '' || $this->chosenPasswords->chosen($user) === false) {
            return null;
        }

        return $hash;
    }

    public function remember(Authenticatable $user, string $hash): void
    {
        $this->store()->record($user, $hash);
    }

    public function forget(Authenticatable $user): void
    {
        if (! $this->enabled() && ! $this->installed()) {
            return;
        }

        $store = $this->store();
        $store->forget($user);

        // The state row is a second table the archive's purge does not reach, and a morph cannot
        // cascade: the trait removes both on a deleted account, so this does too.
        if ($store instanceof PasswordStateStore) {
            $store->forgetState($user);
        }
    }

    public function changedAt(Authenticatable $user): ?array
    {
        if (! $this->enabled()) {
            return null;
        }

        $store = $this->store();

        return $store instanceof PasswordHistoryTimeline ? $store->changedAt($user, self::MOST_CHANGES) : null;
    }

    private function enabled(): bool
    {
        return (bool) $this->config->get('laranail.authkit.passwords.history', false);
    }

    private function installed(): bool
    {
        return class_exists(UnusedPassword::class) && $this->container->bound(PasswordHistoryStore::class);
    }

    private function store(): PasswordHistoryStore
    {
        if (! $this->installed()) {
            throw new RuntimeException('laranail.authkit.passwords.history is on, but laranail/password-history is not installed or its service provider is not registered.');
        }

        return $this->container->make(PasswordHistoryStore::class);
    }
}
