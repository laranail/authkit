<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Simtabi\Laranail\Package\Tools\Database\MigrationGuard;
use Simtabi\Laranail\Package\Tools\Database\GuardedOperation;

/**
 * Builds authkit's guard for one migration operation, from `laranail.authkit.<operation>`.
 *
 * One place names the owner, the config key and the environment-variable prefix, so the listener that
 * guards authkit's own migrations and the deprecated {@see RollbackGuard} cannot disagree about which
 * switch controls a refusal. A rollback reads `laranail.authkit.rollback.*` and says
 * `AUTHKIT_ROLLBACK_ALLOWED`; a guarded `up()` would read `laranail.authkit.migrate.*`.
 */
final class MigrationGuards
{
    public const string OWNER = 'laranail/authkit';

    public const string CONFIG_KEY = 'laranail.authkit';

    public const string ENV_PREFIX = 'AUTHKIT';

    public static function forOperation(GuardedOperation $operation): MigrationGuard
    {
        return MigrationGuard::fromConfig(self::OWNER, self::CONFIG_KEY, $operation, self::ENV_PREFIX);
    }
}
