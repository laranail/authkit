# Account lockout

AuthKit locks an account after repeated password or second-factor proof failures, separately from
request throttling. It is on by default at 100 consecutive failures, the ceiling NIST SP 800-63B-4
sets. Failures accumulate against the resolved account, across IP addresses, email/username aliases,
and web/API login. At the threshold the password is disabled until it is reset or changed, as NIST
requires, and correct credentials do not bypass the lock.

## Install and enable

The policy is on by default and needs its own table, which `php artisan migrate` creates. With
`AUTHKIT_RUN_MIGRATIONS=false`, publish the migration first:

```bash
php artisan vendor:publish --tag=laranail::authkit-lockout-migrations
php artisan migrate
```

The shipped values, which the environment can override:

| Variable | Default |
| --- | --- |
| `AUTHKIT_LOCKOUT_ENABLED` | `true` |
| `AUTHKIT_LOCKOUT_MAX_ATTEMPTS` | `100` |
| `AUTHKIT_LOCKOUT_DURATION_MINUTES` | unset: no expiry |

These map to `laranail.authkit.lockout.enabled`, `max_attempts` and `duration_minutes`. With the
policy on, every sign-in reads this table and every password failure writes it. Until the table
exists, sign-in fails closed with an error that names the migration tag above. To defer installing
it, set `AUTHKIT_LOCKOUT_ENABLED=false`; nothing then bounds guessing from rotating addresses.
`max_attempts` is a positive integer, clamped to at least one. `duration_minutes` is unset, which
means a lock lasts until a reset; a number makes the lock timed, clamped to at least one minute,
and anything that is not a number reads as unset. There is no
user-table migration. The separate table stores an account-key hash, failure count and Unix
lock-expiry timestamp (zero for a lock with no expiry), without raw submitted identifiers or passwords.
Decoy rows for unknown identifiers are keyed with an HMAC-SHA256 digest using `app.key`, so they do not
retain the submitted address or username either.

The default table is `authkit_account_lockouts` on the default database connection. Configure
`laranail.authkit.lockout.table` and `connection` before migration if using a dedicated store.
All application nodes must use the same durable lockout database. Any database failure fails
authentication closed, so install the schema before deploying a release that turns the policy on,
and turn the policy off before rolling the schema back.

## Threshold and recovery

- Known-account credential failures count once per fully failed lookup. A request that resolves the
  same user through two columns counts once. A successful overlapping username/email candidate
  does not penalize another account.
- Both sides treat the same spellings as one identifier: case and surrounding space do not matter,
  anything else does. With the Eloquent provider, a row that only the database's collation matches
  (an accent, a full-width letter) is not that account.
- Unknown identifiers count too, under a decoy row keyed on an HMAC-SHA256 digest of the guard and
  the lowercased, trimmed identifier using `app.key`. The decoy uses the same threshold, duration,
  transaction and storage as a real account's counter. With the same number of failures, a known and
  an unknown identifier therefore answer the same `AuthResult`, status code, body, message and
  headers. No `AccountLocked` or `AccountUnlocked` event is emitted for a decoy, because there is no
  account to name. The decoy can never authenticate or be cleared by a password reset, and rotating
  `app.key` orphans old decoy rows without touching real account locks.
- A valid password clears partial failures when the account is not locked, except for an account with
  a second factor, where only that factor clears them. A failed TOTP or recovery-code
  challenge proof counts once against the same counter, and a successful proof clears partial failures
  when the account is not locked. Counts otherwise remain until a successful sign-in, a password reset
  or change, or explicit clearing; request throttle windows do not reset them.
- A wrong password counts wherever one is asked for: sign-in, password confirmation, two-factor
  enrolment, provider linking, a password change and account deletion. A locked account is refused
  at all of these but the last two, where the right password still works. Those two allow
  ten wrong passwords an hour per account and then answer 429.
- Reaching the threshold returns a lockout immediately. Further attempts against an active lock
  neither extend it nor add to its count.
- **The lock lasts until the password is bound again**, as NIST SP 800-63B-4 section 3.2.2 requires:
  a reset through `ResetUserPassword` or a change through `UpdateUserPassword` lifts it, and so does
  an operator's clear. Time alone never does.
- A lock keeps the terms it was made under. Changing `max_attempts` or `duration_minutes` later
  neither lifts nor shortens it.
- 100 is NIST's upper bound, and a lower number is allowed. The lower it is, the cheaper it is for
  anyone who knows an address to lock its holder out.
- **The cost of NIST's rule** is that the lock can be turned on the holder: anyone who knows an
  address can disable its password with 100 wrong guesses, and the holder then has to reset it. The
  login throttle slows that per address and IP, and bot protection puts a challenge before each
  guess. The unknown-identifier decoy removes the account-existence oracle from triggering the
  threshold; it does not remove the lock itself.
- **A timed lock is an opt-in departure.** Setting `duration_minutes` makes a lock lift after that
  many minutes and restart the count. That bounds how long someone can keep the holder out, at the
  price NIST's rule exists to avoid: an attacker who rotates addresses gets another `max_attempts`
  guesses each period, about 9,600 a day at 100 and 15 minutes. See [standards](standards.md).
- **One residual observation.** A response is inevitably different for an account someone else has
  already locked: that account answers `locked` on its first attempt, while an untouched unknown
  identifier answers `failed`. Triggering the threshold yourself no longer distinguishes the two,
  because both become locked and answer identically.
- **Probing has storage cost.** Each distinct unknown identifier that fails writes one inert decoy
  row, just as each known account's failures write a counter row. Keep the login route throttled and
  monitor the lockout table as security state; the decoy rows are never used to authenticate.
  Nothing prunes them. A decoy row is made to look like a real one, and a lock with no expiry must
  last until a reset, so no rule can delete old decoys without also releasing real accounts.
- An authorized application or operator can clear an account through the service below. There is
  no unauthenticated or public unlock endpoint: the holder's way back is a password reset.

```php
use Simtabi\Laranail\AuthKit\Services\AccountLockout;

$lockout = app(AccountLockout::class);
$seconds = $lockout->retryAfter($user, 'web'); // AccountLockout::UNTIL_RESET when it has no expiry
$lockout->clear($user, 'web'); // reason `manual`; call only after the application's own checks.
```

An application whose reset flow does not go through `ResetUserPassword` lifts the lock itself once
the new password is saved: `$lockout->clear($user, 'web', 'password_reset')`. Otherwise the holder
stays locked out after resetting.

Eloquent accounts are keyed by connection, table, identifier column and ID, so guards/model aliases
for the same physical account share a lock. Different account tables cannot lock one another when
IDs coincide. Non-Eloquent providers are scoped by configured provider name, authenticatable class
and ID; guard aliases over that provider share the state. Custom providers must resolve a known
account independently of password validation, as Laravel's standard providers do.

Clearing request rate limits, allowing a throttle window to expire, or flushing the application
cache leaves the database lock intact. Conversely, clearing an account lock does not clear its
request throttles; both must allow the next attempt. Counter mutations use a database transaction
and row lock on server databases, with retries for concurrency errors.

## Login and token surfaces

The shared credential action returns `AuthStatus::Locked` / `AuthResult::locked($seconds)`.
Web and API JSON login respond with HTTP `429`, `status: locked`, `data.message`,
`data.retry_after`, and a `Retry-After` header. Ordinary browser form submissions return `429` with
that header. Existing request throttles may reject a request before its account is looked up;
that response remains `status: throttled`. Clients must handle `status: locked`, since the policy is
on by default.

A lock with no expiry answers `data.retry_after: null`, sends no `Retry-After` header, and its
message tells the holder to reset the password. `retryAfter()` returns `AccountLockout::UNTIL_RESET`
for it, which is above zero so that a `> 0` check still refuses; compare against the constant before
showing a wait. `lockedException()` and `lockedMessage()` build the same 429 and message for code
that refuses a sign-in itself.

AuthKit also rejects new core-issued tokens and pending API MFA completion while locked. A login
event listener rejects direct Laravel session-guard sign-ins, including passkeys/social sign-ins
and pending browser MFA, and clears the staged guard session/remember cookie before returning
`429`. Standard session guards support this cleanup. Applications with custom authentication
mechanisms that do not use these surfaces must call `assertUnlocked($user, $guard)` before
establishing authentication.

Existing authenticated sessions and issued tokens are not revoked merely because password
attempts trigger a lock. They can continue using authenticated endpoints. This is a sign-in
lockout rather than an account-disable flag. Account deletion removes stored lockout state when
the policy is enabled. Custom deletion paths can call `forget($user, $guard)` after deleting the
account; use `clear()` for recovery, so live counter rows remain safe for concurrent updates.

## Audit events

`AccountLocked` carries `userType`, `userId` and `guard`. It fires once when the threshold creates
a new lock, rather than for every blocked request. `AccountUnlocked` adds `reason`: `manual` for an
operator's clear, `password_reset` and `password_changed` when a new password lifts the lock, or
`expired` for a timed lock. A timed lock's expiry takes effect immediately; its event is emitted when
the next counter mutation observes and clears the expired state. A read of `retryAfter()` does not mutate state.
`AuthenticationFailed` uses reason `locked` for blocked credential/session attempts, including a
known account and an unknown identifier decoy crossing the threshold. `AccountLocked` and
`AccountUnlocked` are never emitted for a decoy: there is no account to name.

Payloads contain no credentials, submitted identifiers or model instances. See [events](events.md)
for listener and transaction semantics, [login](login.md) for credential lookup, and
[security](security.md) for deployment guidance.

---

[← Docs index](../README.md#documentation)
