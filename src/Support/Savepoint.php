<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use Illuminate\Database\Connection;

/**
 * Confine a statement that may fail to a savepoint, on the one driver that needs it.
 *
 * On PostgreSQL a failed statement aborts the whole transaction, so inside a caller's transaction
 * every query after it fails with `25P02 current transaction is aborted`: the check that would
 * explain the failure cannot run, and the caller's own transaction is lost with it. A savepoint
 * rolls back only the statement. MySQL and MariaDB need none, because a failed statement poisons
 * nothing there; and they commit DDL implicitly, so a savepoint inside a transaction Laravel still
 * counts can fail on its own (`1305 SAVEPOINT trans2 does not exist`).
 *
 * The driver name decides, not the transaction level alone: after MySQL's implicit commit the level
 * still reports the transaction Laravel opened. docs/testing.md has the measurements.
 */
final class Savepoint
{
    public static function needed(string $driver, int $transactionLevel): bool
    {
        return $driver === 'pgsql' && $transactionLevel > 0;
    }

    /**
     * @template TResult
     *
     * @param Closure(): TResult $operation
     *
     * @return TResult
     */
    public static function around(Connection $connection, Closure $operation): mixed
    {
        if (! self::needed($connection->getDriverName(), $connection->transactionLevel())) {
            return $operation();
        }

        // Inside a transaction, Laravel's transaction() opens a savepoint and rolls back to it when
        // the operation throws, then rethrows the original exception.
        return $connection->transaction(static fn (): mixed => $operation());
    }
}
