# Suspicious login detection

AuthKit can score each successful sign-in against the account's own history and report the
unusual ones. It is opt-in, stores no address or client string in the clear, and makes no network
call.

A sign-in is scored by a set of checks. Each check that fires adds points; when the total reaches
the threshold, AuthKit dispatches `SuspiciousLoginDetected` and — unless you turn it off — emails
the account holder.

## Install and enable

Migrate before enabling the feature: `php artisan migrate` creates the table. The login path writes
to it, so enabling the feature without it would fail every sign-in. With
`AUTHKIT_RUN_MIGRATIONS=false`, publish the migration first:

```bash
php artisan vendor:publish --tag=laranail::authkit-suspicious-login-migrations
php artisan migrate
```

```env
AUTHKIT_SUSPICIOUS_LOGIN_ENABLED=true
AUTHKIT_SUSPICIOUS_LOGIN_NOTIFY=true
```

The shipped default is disabled, so upgrading alone adds no queries to login and sends no mail.

The reporting threshold is `AUTHKIT_SUSPICIOUS_LOGIN_THRESHOLD`, which defaults to 25 points; the
burst, window and retention settings are listed in [configuration](configuration.md).

## The checks that ship

| Check | Points | Fires when |
|---|---:|---|
| `NewIpCheck` | 10 | The account has signed in successfully before, but never from this address |
| `NewDeviceCheck` | 25 | …never from this browser or app |
| `RecentFailureBurstCheck` | 30 | At least `failure_burst` attempts failed within `failure_window_minutes` before this success |

With the default threshold of 25, a new client or a guessed password is reported and a bare change
of address is not. An address changes for mundane reasons — a mobile network, a train, a VPN — and
a feature that mails the user every time quickly trains them to ignore it.

**The first sign-in an account ever makes is never suspicious.** A check that compares against
history returns nothing when there is no history, otherwise every new account would score on every
signal at once on its first visit.

## What is stored, and what is not

The table holds a keyed SHA-256 digest of the address and of the client string, and never the
values themselves:

| Column | Holds |
|---|---|
| `account_key` | The same digest account lockout keys its counter on |
| `ip_hash`, `device_hash` | `hash_hmac('sha256', $value, config('app.key'))`, or null |
| `successful`, `risk_score`, `reasons` | The verdict |
| `occurred_at` | A Unix timestamp |

Every check needs equality and nothing more, and a keyed digest preserves equality — so retaining
the originals would add disclosure without adding a single capability. Two consequences worth
knowing:

- **The digests are useless outside your application**, because they are keyed on `app.key`.
- **Rotating `app.key` unlinks the stored history.** Past sign-ins stop matching, so the next
  sign-in on a known device scores as new, once. That is the intended trade: rotation makes the
  retained data unreadable rather than leaving it correlatable for ever.

Browser sign-ins are recorded from Laravel's `Login` and `Failed` events. API sign-ins mint a token
without logging a guard in, so they are recorded where they complete instead: the token issued on the
password alone, the token issued after a two-factor challenge, and a sign-in by code with no factor
owed. A password that passes but still owes a second factor is not a sign-in yet, and is recorded
when the challenge is answered. A wrong password against a known account is recorded as a failure on
every path; an identifier that matches no account records nothing, because there is no account to
attribute it to.

Failed attempts are counted and nothing more. `Illuminate\Auth\Events\Failed` carries the
submitted credentials; none of that payload is read by AuthKit or written to the table.

## There is no geolocation, deliberately

AuthKit ships no geolocation or address-reputation driver, and therefore makes no network call on
the sign-in path. A lookup would disclose your users' addresses to a third party on every login,
and it would put an outbound HTTP call between a user and their session.

If you want a location signal, write a check — see below — and own that disclosure explicitly.

## Reacting to it

```php
use Simtabi\Laranail\AuthKit\Events\SuspiciousLoginDetected;

Event::listen(function (SuspiciousLoginDetected $event): void {
    // $event->userType, ->userId, ->guard, ->score, ->reasons
});
```

Like every AuthKit lifecycle event it carries strings and scalars only — never a model, a request
or a credential — so it is safe to log and safe to queue. See [events](events.md).

Set `AUTHKIT_SUSPICIOUS_LOGIN_NOTIFY=false` to keep the scoring and the event and send no mail,
which is the right setting while you are tuning the threshold against real traffic.

## Writing your own check

```php
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskCheckInterface;
use Simtabi\Laranail\AuthKit\Support\{LoginAttempt, LoginHistory};

final class OfficeHoursCheck implements LoginRiskCheckInterface
{
    public function score(): int
    {
        return 15;
    }

    public function evaluate(LoginAttempt $attempt, LoginHistory $history): ?string
    {
        return now()->setTimestamp($attempt->occurredAt)->hour < 6 ? 'odd_hour' : null;
    }
}
```

Add it to `laranail.authkit.suspicious_login.checks`. Return a reason key or null; the key is
stored verbatim on the attempt and resolved for display as
`laranail/authkit::messages.login_risk_reason_<key>`, so add that line to your language files.

A check receives two value objects and no query builder. That is deliberate: the history is read
once per assessment, so the cost of assessing a sign-in does not grow with the number of checks
enabled, and a check is testable without a database.

## Retention

`AUTHKIT_SUSPICIOUS_LOGIN_RETAIN_DAYS` defaults to 90. Nothing enforces it on its own — a package
owns no schedule — so call it from yours:

```php
Schedule::daily()->call(fn () => app(LoginRiskAssessor::class)->prune());
```

Deleting an account drops that account's attempts in the same transaction as the deletion, as
account lockout drops its counter. See [account deletion](account-deletion.md).

---

[← Docs index](../README.md#documentation)
