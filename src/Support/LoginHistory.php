<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

/**
 * What the stored attempts say about an account, read once per assessment.
 *
 * Checks receive this rather than a query builder, so a check is a pure function of two value
 * objects: it cannot issue a query of its own, which keeps the cost of assessment fixed however
 * many checks are enabled, and makes every check testable without a database.
 */
final readonly class LoginHistory
{
    public function __construct(
        public bool $hasTrustedHistory,
        public bool $ipSeen,
        public bool $deviceSeen,
        public int $recentFailures,
    ) {}
}
