<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use RuntimeException;

/**
 * Refuse a migration rollback that would destroy authentication data, outside the environments where
 * rebuilding the schema is part of the normal workflow.
 *
 * `php artisan migrate:rollback` is one keystroke from `php artisan migrate`, and authkit's `down()`
 * methods drop the columns holding every enrolled two-factor secret and recovery code, the tables
 * holding issued tokens and passkeys, and -- in the base migrations -- the `users` table itself.
 * Nothing in the framework asks whether that is intended, and a rollback is not a reversible
 * operation: the schema comes back, the rows do not.
 *
 * `testing` is on the list because the suite rebuilds its schema on every run, and a suite that
 * could not roll back could not run.
 */
final class RollbackGuard
{
    /** @var list<string> */
    public const array DEFAULT_ENVIRONMENTS = ['local', 'development', 'dev', 'testing'];

    /** @throws RuntimeException */
    public static function assertPermitted(string $operation): void
    {
        if (self::permitted()) {
            return;
        }

        // @facade-call-exempt: a migration has no container to inject into; the guard reads the live environment.
        $environment = (string) app()->environment();

        throw new RuntimeException(sprintf(
            'laranail/authkit refuses to %s in the "%s" environment: this destroys authentication '
            . 'data, and the rows do not come back with the schema. Roll back in %s, or set '
            . 'AUTHKIT_ROLLBACK_ALLOWED=true if it really is intended -- take a backup first.',
            $operation,
            $environment,
            implode('/', self::DEFAULT_ENVIRONMENTS),
        ));
    }

    public static function permitted(): bool
    {
        // `config()`, not `env()`: `config:cache` is routine on exactly the servers where this
        // guard matters, and `env()` reads null once the configuration is cached -- which would shut
        // the escape hatch for the one operator who needs it, at the worst possible moment.
        // @facade-call-exempt: a migration has no container to inject into; the guard reads the live configuration.
        if (filter_var(config('laranail.authkit.rollback.allowed', false), FILTER_VALIDATE_BOOLEAN)) {
            return true;
        }

        // @facade-call-exempt: a migration has no container to inject into; the guard reads the live environment.
        return in_array(strtolower((string) app()->environment()), self::DEFAULT_ENVIRONMENTS, true);
    }
}
