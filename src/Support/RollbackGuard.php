<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use RuntimeException;
use Simtabi\Laranail\Package\Tools\Database\GuardedOperation;

/**
 * Refuse a migration rollback that would destroy authentication data, outside the environments where
 * rebuilding the schema is part of the normal workflow.
 *
 * @deprecated since 0.4.0, removable no earlier than 0.5.0. authkit's own migrations are now guarded by a
 *             listener (see `AuthKitServiceProvider::registerMigrationGuard()`), so they no longer call
 *             this. It stays because a migration an application published before 0.4.0 still does, and
 *             a published copy is the application's file: it must keep working. It now delegates to
 *             {@see MigrationGuards}, so the switch, the environments and the refusal are the new
 *             guard's, and the old and the new cannot disagree. For a migration of your own, put
 *             `#[Simtabi\Laranail\Package\Tools\Attributes\Destructive]` on its class instead.
 */
final class RollbackGuard
{
    /**
     * @deprecated read `laranail.authkit.rollback.environments`, which this was the default of.
     *
     * @var list<string>
     */
    public const array DEFAULT_ENVIRONMENTS = ['local', 'development', 'dev', 'testing'];

    /**
     * @deprecated since 0.4.0, see the class.
     *
     * @throws RuntimeException
     */
    public static function assertPermitted(string $operation): void
    {
        MigrationGuards::forOperation(GuardedOperation::Rollback)->check($operation);
    }

    /** @deprecated since 0.4.0, see the class. */
    public static function permitted(): bool
    {
        return MigrationGuards::forOperation(GuardedOperation::Rollback)->permitted();
    }
}
