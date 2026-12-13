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
 * (`$user->passwordState()`) when that package is installed.
 *
 * Without it, the deprecated `password_change_required_at` column on the user model's table answers,
 * exactly as it did before the state row existed. Both are read while the package is installed, so an
 * application that already flagged accounts through the column keeps them flagged until it moves them
 * across (docs/upgrading.md), and a new password lifts whichever holds the flag.
 */
final class PasswordChangeRequirements implements PasswordChangeRequirementsInterface
{
    /** @deprecated since 0.4.0 with the migration that adds it; removable no earlier than 0.5.0. */
    public const string COLUMN = 'password_change_required_at';

    /** @deprecated since 0.4.0, with the column it adds; removable no earlier than 0.5.0. */
    public const string MIGRATION_TAG = 'laranail::authkit-password-change-migrations';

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

        if ($states === null && (! $user instanceof Model || ! $this->hasColumn($user))) {
            throw new RuntimeException(sprintf(
                'The account cannot be flagged: nothing stores the flag. Install laranail/password-history and run php artisan migrate, or (deprecated) publish the %s column: php artisan vendor:publish --tag=%s && php artisan migrate',
                self::COLUMN,
                self::MIGRATION_TAG,
            ));
        }

        if ($this->isRequired($user)) {
            return false;
        }

        if ($states !== null) {
            $states->requireChange($user, $reason);
        } elseif ($user instanceof Model) {
            $user->forceFill([self::COLUMN => $user->fromDateTime($user->freshTimestamp())])->save();
        }

        $this->events->dispatch(new PasswordChangeRequired($user::class, (string) $user->getAuthIdentifier(), $reason));

        return true;
    }

    public function clear(Authenticatable $user): void
    {
        $states = PasswordStates::store($this->container);

        if ($states?->snapshot($user)->changeRequired() === true) {
            $states->clearChangeRequirement($user);
        }

        if ($user instanceof Model && isset($user->{self::COLUMN})) {
            $user->forceFill([self::COLUMN => null])->save();
        }
    }

    public function isRequired(Authenticatable $user): bool
    {
        if (PasswordStates::store($this->container)?->snapshot($user)->changeRequired() === true) {
            return true;
        }

        // `isset` and not a property read: an Eloquent model that prevents access to missing
        // attributes would throw on a column the application never added, and a `GenericUser`
        // warns. Both answer `isset` without either.
        return isset($user->{self::COLUMN});
    }

    public function flagIfBreached(Authenticatable $user, #[SensitiveParameter] string $password): bool
    {
        if (! (bool) $this->config->get('laranail.authkit.passwords.require_change_when_breached', false)
            || ! $this->settings->boolean(PolicySetting::PasswordsCheckBreached, default: true)
            || ! $user instanceof Model
            || $this->isRequired($user)
            || (PasswordStates::store($this->container) === null && ! $this->hasColumn($user))) {
            return false;
        }

        // `verify()` answers true for a password that is not in the corpus, and for one it could not
        // look up: Laravel's verifier fails open, which here means an outage flags no one.
        if ($this->breaches->verify(['value' => $password, 'threshold' => 0])) {
            return false;
        }

        return $this->flag($user, 'breached');
    }

    private function hasColumn(Model $user): bool
    {
        return $user->getConnection()->getSchemaBuilder()->hasColumn($user->getTable(), self::COLUMN);
    }
}
