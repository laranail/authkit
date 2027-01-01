<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Session\Session;

/**
 * Where a browser session keeps, for each guard, the random value its lock state is keyed on and
 * when that guard signed in.
 *
 * Not the session id: Laravel rotates that, and a new id would be a new, unlocked row. One entry
 * per guard, so signing in or out of one leaves another's lock and lifetime alone.
 */
final class SessionStamp
{
    /** Alone, the key every guard shared before; with `:<guard>`, that guard's own. */
    public const string KEY = 'laranail_authkit_session_state';

    public static function key(string $guard): string
    {
        return self::KEY . ':' . $guard;
    }

    /**
     * @param bool $adoptShared take over the stamp written before guards had their own, so a live
     *                          session keeps its clock and its lock
     *
     * @return array{key: string, started_at: int}|null
     */
    public static function read(Session $session, string $guard, bool $adoptShared = false): ?array
    {
        $stamp = self::parse($session->get(self::key($guard)));

        if ($stamp !== null || ! $adoptShared) {
            return $stamp;
        }

        $shared = self::parse($session->get(self::KEY));

        if ($shared !== null) {
            $session->put(self::key($guard), $shared);
            $session->forget(self::KEY);
        }

        return $shared;
    }

    /** @return array{key: string, started_at: int} */
    public static function start(Session $session, string $guard): array
    {
        $stamp = ['key' => bin2hex(random_bytes(32)), 'started_at' => now()->getTimestamp()];
        $session->put(self::key($guard), $stamp);

        return $stamp;
    }

    /** @return array{key: string, started_at: int}|null */
    public static function parse(mixed $value): ?array
    {
        if (! is_array($value) || ! is_string($value['key'] ?? null) || strlen($value['key']) !== 64 || ! is_int($value['started_at'] ?? null)) {
            return null;
        }

        return ['key' => $value['key'], 'started_at' => $value['started_at']];
    }
}
