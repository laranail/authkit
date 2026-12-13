<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use RuntimeException;
use SensitiveParameter;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Support\PasswordStates;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Simtabi\Laranail\AuthKit\Events\PasswordChangeRequired;
use Simtabi\Laranail\AuthKit\Contracts\AuthKitSettingsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

/**
 * The forced-change flag, kept in laranail/password-history's per-account state row
 * (`$user->passwordState()`).
 *
 * That package is suggested, not required. Without it nothing stores the flag: no account is treated
 * as flagged, and `flag()` throws, saying what to install. The `password_change_required_at` column
 * an earlier release could add to the users table is no longer read or written (docs/upgrading.md).
 */
final class PasswordChangeRequirements implements PasswordChangeRequirementsInterface
{
    public function __construct(
        private Container $container,
        private Repository $config,
        private Dispatcher $events,
        private AuthKitSettingsInterface $settings,
        private UncompromisedVerifier $breaches,
    ) {}

    public function flag(Authenticatable $user, string $reason): bool
    {
        $states = PasswordStates::store($this->container);

        if ($states === null) {
            throw new RuntimeException('The account cannot be flagged: nothing stores the flag. Install laranail/password-history and run php artisan migrate.');
        }

        if ($states->snapshot($user)->changeRequired()) {
            return false;
        }

        $states->requireChange($user, $reason);

        $this->events->dispatch(new PasswordChangeRequired($user::class, (string) $user->getAuthIdentifier(), $reason));

        return true;
    }

    public function clear(Authenticatable $user): void
    {
        $states = PasswordStates::store($this->container);

        if ($states?->snapshot($user)->changeRequired() === true) {
            $states->clearChangeRequirement($user);
        }
    }

    public function isRequired(Authenticatable $user): bool
    {
        return PasswordStates::store($this->container)?->snapshot($user)->changeRequired() === true;
    }

    public function flagIfBreached(Authenticatable $user, #[SensitiveParameter] string $password): bool
    {
        if (! (bool) $this->config->get('laranail.authkit.passwords.require_change_when_breached', false)
            || ! $this->settings->boolean(PolicySetting::PasswordsCheckBreached, default: true)
            || ! $user instanceof Model
            || $this->isRequired($user)
            || PasswordStates::store($this->container) === null) {
            return false;
        }

        // `verify()` answers true for a password that is not in the corpus, and for one it could not
        // look up: Laravel's verifier fails open, which here means an outage flags no one.
        if ($this->breaches->verify(['value' => $password, 'threshold' => 0])) {
            return false;
        }

        return $this->flag($user, 'breached');
    }
}
