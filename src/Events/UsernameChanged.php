<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * An account changed its username.
 *
 * Carries neither the account object nor the handles: a listener that logged the old and new values
 * would rebuild, in the application's own log, the record `usernames.history` exists to keep in one
 * bounded place with a reserve window on it. The account is named the way every other event here
 * names it, by model class and identifier, so a listener can load exactly what it needs.
 *
 * `changedAt` is the moment the change was written, as an ISO 8601 string, because a listener that
 * queues cannot rely on "now" being the same when it runs.
 */
final readonly class UsernameChanged
{
    public function __construct(
        public string $userType,
        public string $userId,
        public string $changedAt,
    ) {}
}
