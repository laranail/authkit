<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Support\Collection;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * The seam in front of `Services\BrowserSessionService`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(BrowserSessionsInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface BrowserSessionsInterface
{
    /** Whether sessions are stored somewhere this service can actually read. */
    public function isSupported(): bool;

    /**
     * Every session row belonging to a user, most recently active first.
     *
     * The current device is flagged rather than filtered out, because a device list whose own
     * entry is missing reads as though something is wrong with it.
     *
     * @return Collection<int, object{id: string, handle: string, ip_address: ?string, user_agent: ?string, last_activity: int, is_current_device: bool}>
     */
    public function forUser(Authenticatable $user, ?string $currentSessionId = null): Collection;

    /**
     * Delete every session row for a user except the one they are using.
     *
     * Laravel's own `logoutOtherDevices()` only rotates the password hash held in each session,
     * which invalidates the other browsers on their next request but leaves their rows in place.
     * Those rows keep the devices showing as active in any list built from the table, so someone
     * who has just signed out a stolen laptop still sees it there. Deleting the rows is what makes
     * the action match what it says it does.
     *
     * @return int the number of rows removed
     */
    public function deleteOthersFor(Authenticatable $user, ?string $currentSessionId = null): int;

    /**
     * Delete all but a user's `$keep` most recently active session rows.
     *
     * @return int the number of rows removed
     */
    public function deleteOldestFor(Authenticatable $user, int $keep): int;

    /**
     * Delete the user's sessions named by their handles, never the current one.
     *
     * A handle is what {@see forUser()} lists for each session: an HMAC of its id, so the id itself,
     * which would let anyone holding it ride that session, never reaches a page. A handle that names
     * another user's session, or none, deletes nothing.
     *
     * @param list<string> $handles
     *
     * @return int the number of rows removed
     */
    public function deleteFor(Authenticatable $user, array $handles, ?string $currentSessionId = null): int;
}
