<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use RuntimeException;
use SensitiveParameter;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Simtabi\Laranail\AuthKit\Events\PasswordChangeRequired;
use Simtabi\Laranail\AuthKit\Contracts\AuthKitSettingsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

final class PasswordChangeRequirements implements PasswordChangeRequirementsInterface
{
    /** The users-table column the publish-only migration adds. */
    public const string COLUMN = 'password_change_required_at';

    /** The publish tag that adds it, named in every error that needs it. */
    public const string MIGRATION_TAG = 'laranail::authkit-password-change-migrations';

    public function __construct(
        private Repository $config,
        private Dispatcher $events,
        private AuthKitSettingsInterface $settings,
        private UncompromisedVerifier $breaches,
    ) {}

    public function flag(Authenticatable $user, string $reason): bool
    {
        if (! $user instanceof Model || ! $this->hasColumn($user)) {
            throw new RuntimeException(sprintf(
                'The account cannot be flagged: its table has no %s column. Publish and run the migration: php artisan vendor:publish --tag=%s && php artisan migrate',
                self::COLUMN,
                self::MIGRATION_TAG,
            ));
        }

        if ($this->isRequired($user)) {
            return false;
        }

        $user->forceFill([self::COLUMN => $user->fromDateTime($user->freshTimestamp())])->save();

        $this->events->dispatch(new PasswordChangeRequired($user::class, (string) $user->getAuthIdentifier(), $reason));

        return true;
    }

    public function clear(Authenticatable $user): void
    {
        if ($user instanceof Model && $this->isRequired($user)) {
            $user->forceFill([self::COLUMN => null])->save();
        }
    }

    public function isRequired(Authenticatable $user): bool
    {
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
            || ! $this->hasColumn($user)) {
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
