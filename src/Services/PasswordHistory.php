<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use RuntimeException;
use Carbon\CarbonImmutable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\Password\PasswordManager;
use Illuminate\Contracts\Validation\ValidationRule;
use Simtabi\Laranail\Password\Rules\UnusedPassword;
use Simtabi\Laranail\AuthKit\Rules\PasswordNotReused;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordHistoryInterface;
use Simtabi\Laranail\Password\Domain\Contracts\HistoryRepository;
use Simtabi\Laranail\Password\Domain\ValueObjects\HashedPassword;
use Simtabi\Laranail\Password\Domain\ValueObjects\PasswordOrigin;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

/**
 * `passwords.history`, kept by laranail/password.
 *
 * That package is suggested, not required: its classes are only named here until history is on,
 * and a missing package is reported when it is first needed, as `settings.store` does for
 * laranail/settings. How many passwords are remembered is laranail/password's own `keep`.
 *
 * Everything that writes goes through {@see PasswordManager} rather than the repositories, because
 * the manager commits the archive row and the per-account state row in **one** transaction. The
 * two packages this replaces used two, so a state write that failed left an archive entry claiming
 * a change that had not happened.
 */
final readonly class PasswordHistory implements PasswordHistoryInterface
{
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

        $this->assertInstalled();

        return new PasswordNotReused($user, $this->passwords, $this->container);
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
        // PasswordOrigin::Chosen, and not a parameter, because `outgoing()` above returns null
        // unless `chosenPasswords->chosen($user)` holds -- so the only hash that reaches here is
        // one the account holder chose. The origin recorded is the OUTGOING password's, not the
        // incoming one's: this row is the password being replaced.
        $this->manager()->recordChange(
            $user,
            HashedPassword::of($hash),
            PasswordOrigin::Chosen,
        );
    }

    public function forget(Authenticatable $user): void
    {
        if (! $this->enabled() && ! $this->installed()) {
            return;
        }

        // One call, one transaction, both tables. This used to read the archive store, forget it,
        // then test the store for a second interface and forget the state row separately -- two
        // writes that could half-succeed, and a capability check that silently did nothing if the
        // store did not implement it.
        $this->manager()->forget($user);
    }

    /** @return list<CarbonImmutable>|null */
    public function changedAt(Authenticatable $user): ?array
    {
        if (! $this->enabled()) {
            return null;
        }

        // No `instanceof` test any more: the timeline is part of HistoryRepository, so a store
        // that satisfies the contract answers this. The bound used to be a local constant
        // guarding against a misconfigured `keep`; the package bounds it by its own `keep`.
        return $this->manager()->changedAt($user);
    }

    private function enabled(): bool
    {
        return (bool) $this->config->get('laranail.authkit.passwords.history', false);
    }

    private function installed(): bool
    {
        return class_exists(UnusedPassword::class) && $this->container->bound(HistoryRepository::class);
    }

    private function manager(): PasswordManager
    {
        $this->assertInstalled();

        return $this->container->make(PasswordManager::class);
    }

    private function assertInstalled(): void
    {
        if (! $this->installed()) {
            throw new RuntimeException('laranail.authkit.passwords.history is on, but laranail/password is not installed or its service provider is not registered.');
        }
    }
}
