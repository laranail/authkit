# Lifecycle events and audit hooks

`laranail/authkit` dispatches the public events below through Laravel's normal event dispatcher.
Classes live under `Simtabi\Laranail\AuthKit\Events`. Payloads are immutable metadata snapshots: scalar IDs,
booleans and, for OAuth consent, scope-name lists. They contain no model/request objects,
passwords, bearer/provider tokens, authorization codes, recovery values or client secrets.

## Event catalog

| Event | Public payload | Dispatch point |
| --- | --- | --- |
| `AccountLocked` | `userType: string`, `userId: string`, `guard: string` | A failed credential lookup reaches the configured account threshold. Repeated blocked requests do not repeat this event. |
| `AccountUnlocked` | `userType: string`, `userId: string`, `guard: string`, `reason: string` | An explicit clear removes an active lock (`manual`), a password reset or change lifts it (`password_reset`, `password_changed`), or a counter update observes a timed lock's expiry (`expired`). Expiry itself needs no scheduled job. |
| `SuspiciousLoginDetected` | `userType: string`, `userId: string`, `guard: string`, `score: int`, `reasons: array` | A successful sign-in scores at or above `suspicious_login.threshold`. Carries the reason keys that fired, never the address or the client string — the package holds only digests of those. See [suspicious login detection](suspicious-login.md). |
| `AccountClaimed` | `userType: string`, `userId: string`, `proof: string` | The first proof of an unverified account's mailbox (`password_reset`, `one_time_code` or `identity_provider`), after AuthKit removed every way into the account its registrant could have added, inside the claim's transaction. Synchronous listeners remove what the application stores; one that throws rolls the claim back. See [pre-registered accounts](pre-registered-accounts.md). |
| `AccountDeleting` | `userType: string`, `userId: string` | After current-password proof, before credential cleanup and deletion, inside the account transaction. Synchronous listeners can clean up dependent data or veto deletion. |
| `AccountDeleted` | `userType: string`, `userId: string` | After the deletion action transaction succeeds. Does not fire when validation, cleanup or model deletion fails. |
| `AuthenticationFailed` | `guard: string`, `reason: string` | A credential attempt is rejected or throttled. `reason` is `invalid_credentials`, `throttled` or `locked`; no submitted identifier is included. |
| `PasswordUpdated` | `userType: string`, `userId: string`, `operation: string` | After password persistence and token revocation complete. `operation` is `reset` or `update`. A hash rewritten at sign-in by Unicode normalisation is not a password change and does not emit it. |
| `PasswordChangeRequired` | `userType: string`, `userId: string`, `reason: string` | An account was newly flagged to change its password: `reason` is `breached` from the sign-in breach check, or the text given to `laranail::authkit.require-password-change`. An account already flagged does not emit it again. See [forcing a password change](passwords.md#forcing-a-password-change). |
| `EmailChangeRequested` | `userType: string`, `userId: string` | After a pending change is stored and verification mail is sent to the new address. |
| `EmailChanged` | `userType: string`, `userId: string` | After the new address is proved, saved, and the account's tokens and other browser sessions are revoked. Invalid or replayed proofs do not emit this. |
| `EmailChangeCancelled` | `userType: string`, `userId: string` | After explicit cancellation removes a pending record. |
| `ProfileUpdated` | `userType: string`, `userId: string` | After the profile action completes, including initiation of a pending email change. Field values are excluded. |
| `UsernameChanged` | `userType: string`, `userId: string`, `changedAt: string` | After a profile update changed the username, in the same request as the write. Neither handle is included: see [usernames](usernames.md#what-is-kept-and-what-is-not). |
| `EmailConfirmed` | `userType: string`, `userId: string`, `confirmedAt: string` | Relayed from the framework's `Illuminate\Auth\Events\Verified`, so it fires for Fortify's endpoint and for `EmailVerificationRequest::fulfill()` alike. Writing the column raises nothing on its own; dispatch `Verified` yourself there. See [email verification](email-verification.md#when-an-address-is-proved). |
| `RecoveryCodesRegenerated` | `userType: string`, `userId: string` | After replacement recovery codes are stored. No codes are included. |
| `RecoveryCodeUsed` | `userType: string`, `userId: string`, `remaining: int` | After a recovery code is spent, at a sign-in challenge or a step-up. The code is not included; `remaining` is how many unspent codes are left. |
| `PolicySettingChanged` | `key: string`, `scope: string` | A policy value authkit reads was saved or removed in laranail/settings, while `settings.store` is `laranail-settings`. Carries the key, never the value. See [policy settings](policy-settings.md). |
| `SessionLocked` | `userType: string`, `userId: string`, `reason: string` | A token or browser session was locked without signing out: `reason` is `idle` or `request`. See [sessions](sessions.md). |
| `SessionUnlocked` | `userType: string`, `userId: string` | A locked token or session was unlocked with the password. |
| `BreachCheckUnavailable` | `status: int` | The breached-password lookup did not answer, so a password was accepted without it. See [passwords](passwords.md#the-breach-check). |
| `SessionAuthenticated` | `userType: string`, `userId: string`, `guard: string`, `remember: bool` | After `LoginUser` authenticates the guard and regenerates the session; credential checks alone do not emit this. |
| `SessionLoggedOut` | `userType: ?string`, `userId: ?string`, `guard: string` | After guard logout, session invalidation and CSRF rotation. User metadata may be null when no session user existed. |
| `TokenIssued` | `userType: string`, `userId: string`, `driver: string` | After the core issuer registry returns a token; `driver` is the selected issuer. Direct backend calls are outside this hook. |
| `TokensRevoked` | `userType: string`, `userId: string`, `scope: string` | After the owning registry/issuer completes a revocation operation. `scope` is `current` (logout), `all` (password change or reset, confirmed email change, account deletion), `one` (`DELETE /user/tokens/{token}`), `others` (`DELETE /user/tokens/others`), `evicted` (over `sessions.max_per_account`) or `expired` (past `sessions.absolute_lifetime_minutes`); this is not a count of changed tokens. |
| `TwoFactorDisabled` | `userType: string`, `userId: string` | After disabling an enabled factor; an already-disabled account does not emit a second event. |
| `TwoFactorEnabled` | `userType: string`, `userId: string` | After a factor's enrolment is confirmed, whichever method; beginning enrolment and an invalid confirmation do not emit it. |
| `UserRegistered` | `userType: string`, `userId: string` | After the core registration action persists a user; independent of the HTTP-only Laravel `Registered` event. |

`userType`/`actorType` are the authenticatable PHP class names; IDs are strings so UUID and integer
models share one contract. Nullable fields are marked `?`. These are public payloads; listeners
should use the named properties rather than infer a meaning from dispatch order.

### One-time code events

| Event | When | Carries |
|---|---|---|
| `OneTimeCodeSent` | A code reached a channel | model class, id, purpose, method, channel, masked destination |
| `OneTimeCodeDeliveryFailed` | A code could not be sent | the same, plus a classified `reason` |

`reason` is one of `no_channel`, `no_destination`, `transport_failed` or `not_allowed` — a classified value, never
a transport's own message, which can quote the address or number it failed to reach. Neither event
carries the code, and `destinationHint` is masked, so a listener that logs either writes no
credential and no contact detail.

## Register a listener

In the host application's service provider `boot()` method:

```php
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Simtabi\Laranail\AuthKit\Events\PasswordUpdated;

Event::listen(PasswordUpdated::class, function (PasswordUpdated $event): void {
    Log::info('authkit.PasswordUpdated', get_object_vars($event));
});
```

Use your application's audit channel or listener class when it needs persistence or another sink.
Normal Laravel event discovery and class listeners work too. The package provides extension hooks,
not an audit table, retention policy or external logging service.

## Ownership and existing framework events

These hooks belong to the core actions/services. Browser and API callers share them rather than
re-dispatching the same event in each controller. A custom action that replaces a binding owns the
responsibility for preserving any event contract its application relies on.

Laravel/Fortify events remain available: for example, the HTTP registration controllers dispatch
Laravel's `Registered`, verification dispatches `Verified`, and session guards dispatch their own
login/logout events. A package event and a framework event may describe different stages of one
flow; subscribe to the stage you intend to audit.

The profile hook covers profile-action completion; use `EmailChanged` to audit the actual verified
address replacement. Email values and verification proofs are excluded from all event payloads. Token revocation hooks report completed operations even when no tokens exist;
no affected-row count is promised. Factor lifecycle events exclude enrollment secrets and codes.

## Listener execution and transactions

Dispatch is synchronous after the operation described above completes. Listener exceptions
propagate; a failing listener can interrupt the response after a write has already happened. Keep
authentication-path listeners small and reliable, or queue expensive work.

Events do not start or commit a surrounding application transaction. If an application wraps an
operation in a transaction, its audit consumer must respect commit/rollback (for example, queue
listeners with the host's after-commit configuration). A synchronous event is not a durable
outbox or proof that a caller's later transaction committed. No listener can veto an operation
by returning `false`; replace the documented action/contract for pre-operation policy.

## Verification

The normal test suite covers payload contracts, successful dispatch counts and rejection paths.
For a focused check:

```bash
XDEBUG_MODE=off vendor/bin/pest --colors=never --no-coverage tests/Architecture/EventPayloadTest.php tests/Feature/LifecycleEventsTest.php
```

OAuth's authorization/device tests additionally cover approve, deny and invalid session tokens.
Social's deliberate-connect tests additionally cover idempotent and refused linking.

---

[← Docs index](../README.md#documentation)
