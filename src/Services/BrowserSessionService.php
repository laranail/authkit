<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use stdClass;
use Illuminate\Support\Collection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\DatabaseManager;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\SessionOwner;
use Illuminate\Contracts\Config\Repository as Config;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;

/**
 * Reads and prunes the rows behind a user's signed-in browsers.
 *
 * Everything here is only meaningful when sessions are stored in the database. With the file,
 * cookie or array driver there is no per-user index to read, so a device list cannot be built and
 * other devices cannot be signed out by deleting rows -- `isSupported()` reports that rather than
 * silently returning an empty list, because "you have no other sessions" and "this application
 * cannot see your sessions" are very different answers to give someone checking their account
 * security.
 *
 * The `sessions` table keys rows only by numeric `user_id`, so every query here narrows candidates
 * through `SessionOwner` before reading or deleting them. Two authenticatable populations sharing a
 * primary key value therefore never see or remove each other's browser sessions.
 *
 * This sits between the actions and the database on purpose: the table name, the driver check and
 * the current-device comparison are infrastructure details, and an action that reached for them
 * directly would have to be rewritten by anyone storing sessions elsewhere.
 */
class BrowserSessionService implements BrowserSessionsInterface
{
    public function __construct(
        private readonly DatabaseManager $db,
        private readonly Config $config,
        private readonly SessionOwner $owners,
    ) {}

    /** Whether sessions are stored somewhere this service can actually read. */
    public function isSupported(): bool
    {
        return $this->config->get('session.driver') === 'database';
    }

    /**
     * Every session row belonging to a user, most recently active first.
     *
     * The current device is flagged rather than filtered out, because a device list whose own
     * entry is missing reads as though something is wrong with it.
     *
     * @return Collection<int, object{id: string, handle: string, ip_address: ?string, user_agent: ?string, last_activity: int, is_current_device: bool}>
     */
    public function forUser(Authenticatable $user, ?string $currentSessionId = null): Collection
    {
        if (! $this->isSupported()) {
            return new Collection;
        }

        return new Collection($this->rowsFor($user, $currentSessionId));
    }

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
    public function deleteOthersFor(Authenticatable $user, ?string $currentSessionId = null): int
    {
        if (! $this->isSupported()) {
            return 0;
        }

        $ids = $this->ownedRows($user)
            ->pluck('id')
            ->map(static fn (mixed $id): string => (string) $id)
            ->reject(fn (string $id): bool => $currentSessionId !== null && $id === $currentSessionId)
            ->values()
            ->all();

        return $ids === []
            ? 0
            : $this->query()
                ->where('user_id', $user->getAuthIdentifier())
                ->whereIn('id', $ids)
                ->delete();
    }

    /**
     * Delete all but a user's `$keep` most recently active session rows, for a cap on how many
     * browsers an account may have signed in at once.
     *
     * @return int the number of rows removed
     */
    public function deleteFor(Authenticatable $user, array $handles, ?string $currentSessionId = null): int
    {
        if (! $this->isSupported() || $handles === []) {
            return 0;
        }

        $wanted = array_flip(array_filter($handles, is_string(...)));

        // Matched in PHP rather than in SQL: the handle is a keyed digest, so the table cannot be
        // searched by it. An account holds a handful of sessions, which is what makes this cheap.
        $ids = $this->ownedRows($user)
            ->pluck('id')
            ->map(static fn (mixed $id): string => (string) $id)
            ->filter(fn (string $id): bool => $id !== $currentSessionId && isset($wanted[$this->handle($id)]))
            ->values()
            ->all();

        return $ids === []
            ? 0
            : $this->query()
                ->where('user_id', $user->getAuthIdentifier())
                ->whereIn('id', $ids)
                ->delete();
    }

    public function deleteOldestFor(Authenticatable $user, int $keep): int
    {
        if (! $this->isSupported()) {
            return 0;
        }

        // Sliced here rather than with OFFSET, which some drivers accept only beside a LIMIT.
        $oldest = array_slice(
            $this->ownedRows($user, orderById: true)
                ->pluck('id')
                ->map(static fn (mixed $id): string => (string) $id)
                ->all(),
            max(0, $keep),
        );

        return $oldest === []
            ? 0
            : $this->query()
                ->where('user_id', $user->getAuthIdentifier())
                ->whereIn('id', $oldest)
                ->delete();
    }

    /**
     * Candidate rows for the numeric user id, narrowed to the user's owner population.
     *
     * @return Collection<int, stdClass>
     */
    private function ownedRows(Authenticatable $user, bool $orderById = false): Collection
    {
        $query = $this->query()
            ->where('user_id', $user->getAuthIdentifier())
            ->orderByDesc('last_activity');

        if ($orderById) {
            $query->orderByDesc('id');
        }

        return $query
            ->get()
            ->filter(fn (stdClass $session): bool => $this->owners->owns($user, $session))
            ->values();
    }

    /**
     * The rows as plain objects, most recently active first.
     *
     * Typed as an array before it is wrapped: `Collection`'s value type is invariant, so a
     * collection of `stdClass` rows would not satisfy the declared shape, while an array's would.
     *
     * @return array<int, object{id: string, handle: string, ip_address: ?string, user_agent: ?string, last_activity: int, is_current_device: bool}>
     */
    private function rowsFor(Authenticatable $user, ?string $currentSessionId): array
    {
        return $this->ownedRows($user)
            ->map(function (stdClass $session) use ($currentSessionId): object {
                $row = (array) $session;
                $id = (string) ($row['id'] ?? '');

                return (object) [
                    'id'                => $id,
                    'handle'            => $this->handle($id),
                    'ip_address'        => isset($row['ip_address']) ? (string) $row['ip_address'] : null,
                    'user_agent'        => isset($row['user_agent']) ? (string) $row['user_agent'] : null,
                    'last_activity'     => (int) ($row['last_activity'] ?? 0),
                    'is_current_device' => $currentSessionId !== null && $id === $currentSessionId,
                ];
            })
            ->values()
            ->all();
    }

    /** An opaque name for a session, keyed with the application key, safe to put on a page. */
    private function handle(string $id): string
    {
        return hash_hmac('sha256', 'authkit.session.v1|' . $id, (string) $this->config->get('app.key'));
    }

    private function query(): Builder
    {
        return $this->db
            ->connection($this->config->get('session.connection'))
            ->table($this->config->get('session.table', 'sessions'));
    }
}
