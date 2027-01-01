# Session lock, lifetime and limits

What happens to a signed-in token or browser session after sign-in: it can lock without signing
out, it can end after an absolute lifetime, and an account can be held to a number of them.

## Off until set

Every setting below is `null` until an application sets it, so an existing install behaves as it
did. For an application that must meet NIST SP 800-63B-4 at AAL2, which asks for reauthentication
after at most an hour without use and at least once every 24 hours:

| Environment variable | Value for NIST AAL2 |
| --- | --- |
| `AUTHKIT_SESSIONS_IDLE_LOCK_MINUTES` | 60 |
| `AUTHKIT_SESSIONS_ABSOLUTE_LIFETIME_MINUTES` | 1440 |
| `AUTHKIT_SESSIONS_MAX_PER_ACCOUNT` | as many devices as a person reasonably uses, such as 5 |

| Setting | Default | Effect |
| --- | --- | --- |
| `sessions.idle_lock_minutes` | `null` | Lock a token or session after this long without a request. |
| `sessions.absolute_lifetime_minutes` | `null` | End a token or session this long after sign-in, used or not. |
| `sessions.max_per_account` | `null` | Revoke the least recently used tokens, and browsers, beyond this many. |
| `sessions.connection`, `sessions.table` | `null`, `authkit_session_states` | Where the state is kept. |

The first three can also be changed at runtime from the database; see [policy settings](policy-settings.md).

## Locking without signing out

A locked token is still a valid token. Every API route behind the `laranail-authkit-unlocked`
middleware refuses it with `423`:

```json
{ "status": "failed", "data": { "reason": "session_locked", "message": "This session is locked. Enter your password to unlock it." } }
```

The client shows a password prompt and sends it to `POST /api/auth/user/unlock`. Nothing it had
open is lost: there is no new token, no new sign-in, and no second factor to repeat. A locked
client can still read `GET /api/auth/user`, ask `GET /api/auth/user/lock`, unlock, and log out.

A lock comes from two places:

- **Idle**: no request for `idle_lock_minutes`. The request that arrives after that time is the one
  that finds the lock. Idle time counts from sign-in until the first request, so a token first used
  two hours after it was issued is locked on that use.
- **On request**: `POST /api/auth/user/lock`, for a client's own "lock now" button. This works
  whether or not an idle time is set.

A wrong unlock password counts toward [account lockout](account-lockout.md) exactly as a failed
sign-in does, so a stolen, locked phone cannot be used to guess the password. A locked account
cannot be unlocked by its sessions either; it needs a password reset.

The lock belongs to one credential. Locking a phone's token leaves a laptop's token alone.

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /api/auth/user/lock` | none | `locked`, `idle_lock_minutes`, `locks_in` and `expires_in`, in seconds. Reading it is not activity. |
| `POST /api/auth/user/lock` | none | Locks this token or session now. |
| `POST /api/auth/user/unlock` | `password` or `code` | Unlocks it; `422` on a wrong password or code, `429` once the account locks or the code budget is spent. |
| `POST /api/auth/user/unlock/code` | none | `202`: emails a code to unlock with, for an account with no password of its own. |

An account a provider created has no password it knows, so it unlocks with an emailed code. The
code is a password-confirmation code, for
[passwordless accounts only](api-routes.md#password-confirmation) by default, bound to the account and to that step; a wrong one counts
against the code budget, not the account lockout.

### An account's own idle lock

An account may lock sooner than the application does. Name a user attribute holding its own idle
lock, in minutes, in `sessions.idle_lock_attribute`; the shorter of the two applies. It is never
longer than `sessions.idle_lock_minutes`. While that setting is off it adds no lock, unless
`sessions.idle_lock_by_account_alone` is `true`: then each account with a value locks after it (a day
at most) and an account with none never does. The
application owns the column and the page where an account sets it.

## Absolute lifetime

Once `absolute_lifetime_minutes` have passed since sign-in, the next request ends the credential
and answers `401` with `reason: session_expired`. A token is revoked; a browser is signed out
through its guard, which also stops its remember-me cookie, so it cannot sign straight back in and
restart the clock. A token's lifetime counts from when it was issued, and a browser's from its
sign-in. No password extends it: unlocking a session past its lifetime ends it instead. Signing in
again does restart it, because a full sign-in is the reauthentication the lifetime asks for; it
also clears any lock the browser held, for this account or another one.

`tokens.expires_after_minutes` still applies, and whichever comes first wins.

## How many an account may hold

With `max_per_account` set, issuing a token beyond the limit revokes the account's least recently
used tokens and dispatches `TokensRevoked` with scope `evicted`. The token just issued is kept:
where token ids are random (Passport), every token issued in that same second is, until the next
sign-in.

Revoked and expired tokens do not count, except an expired access token whose refresh token still
works. The cap reads the user model's `tokens()` relation. Passport's leaves out clients with no
`provider` unless the model belongs to the `api` guard's provider, so on another guard those tokens
are not capped. With the `database` session
driver, a browser sign-in does the same to the account's least recently active browsers. With any
other session driver there are no rows to count, and only tokens are capped.

## Using it on your own routes

The middleware works on any route after authentication, token or session:

```php
use Simtabi\Laranail\AuthKit\Support\AuthKit;

Route::middleware(['auth:sanctum', AuthKit::unlockedMiddleware()])->group(function (): void {
    Route::get('/invoices', ListInvoices::class);
});
```

`AuthKit::accountMiddleware()` already includes it, and every token-authenticated API route
carries it except `GET /user`, logout and the three lock routes. `UnlockedMiddlewareCoverageTest` fails if a new one does not.

## How it is kept

One row per credential in `authkit_session_states`, created by `php artisan migrate`, holding only
SHA-256 digests of the token or session and of the account, and four timestamps. It is a table and
not the cache, so clearing the cache unlocks nothing. A browser's row is keyed on a random value
kept in its session rather than on the session id, which Laravel rotates. Activity is written at
most once a minute.

Like account lockout, the check fails closed: if the table is missing, the routes behind the
middleware answer `500` with an error naming it, rather than answering as though nothing were
locked. `php artisan laranail::authkit.doctor` reports a missing table.

Rows are deleted when the account is deleted and when the client logs out. Locks and unlocks
dispatch `SessionLocked` (with `reason` `idle` or `request`) and `SessionUnlocked`. To keep state
elsewhere, bind `SessionStatesInterface`; see [extending](extending.md).

## Pruning the table

A token revoked elsewhere, or a browser whose session simply expired, leaves its row behind.
`Models\SessionState` is `MassPrunable`:

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('model:prune', ['--model' => [
    \Simtabi\Laranail\AuthKit\Models\SessionState::class,
    \Simtabi\Laranail\AuthKit\Models\OneTimeCode::class,
]])->daily();
```

It removes a row unused for a day, or for `idle_lock_minutes` when that is longer, and any row past
the absolute lifetime. Pruning cannot unlock anything: a credential whose row is gone gets a new
one counted from its issue or sign-in, so it comes back as locked as it was. The exception is a lock
made on request with no idle lock set, which the row alone remembers, so such a row is kept.

## Two things to know before turning it on

- **On an existing install**, the first request after an upgrade creates each credential's row,
  counted from when the token was issued. With `idle_lock_minutes` set in the same deploy, every
  token issued longer ago than that is locked on its next use, and its user enters their password
  once.
- **A token an application issues to a script** reaches the same routes, and a script cannot answer
  a password prompt. Keep such routes outside `laranail-authkit-unlocked`, or leave
  `idle_lock_minutes` unset.

## Token refresh

A refresh grant issues a new token, which starts unlocked with a new lifetime. The adapter that
handles the grant keeps the limits by calling `TokenContinuityInterface`:

```php
$continuity->continueToken($user, $previousTokenId, $nextTokenId, $previousIssuedAt);
```

The ids are `oauth_access_token_id` values, as Passport names its tokens. Without that call, a
client passes the idle lock and the absolute lifetime by refreshing.

---

[← Docs index](../README.md#documentation)
