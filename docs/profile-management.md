# Profile management

Retain `update-profile-information` in `laranail.authkit.fortify.features` to enable profile and
email-change API routes. `UpdateUserProfileInformation` implements Fortify's
`UpdatesUserProfileInformation` contract and accepts a required name and a unique email address.
Name changes are saved immediately. A different email starts a pending verified change for every
user, including models that do not implement `MustVerifyEmail`; the current address and verification
state remain active until the new address is proved. Email changes are high-risk account changes:
both the profile update that starts one (`PUT /user/profile-information`) and the email-change
request, verification, resend and cancellation endpoints require fresh password confirmation. A
client confirms with `POST /user/confirm-password` first and answers `423
password_confirmation_required` until it does. Custom profile actions must preserve this rule and
the step-up check; an ordinary profile-update token ability or scope is not enough on its own.

## Verified email change

Authenticated API clients use these endpoints (default prefix `/api/auth`):

| Method and path | Input / result |
| --- | --- |
| `POST /api/auth/user/email-change` | Send `email`; returns `data.pending` with normalized `email` and Unix `expires_at`. Sends a link to the new address. |
| `GET /api/auth/user/email-change` | Returns the current pending change or `null`. |
| `POST /api/auth/user/email-change/verify` | Send `token` from the link, using the same account's bearer token. Applies the address and clears pending state. |
| `GET /api/auth/user/email-change/verify?token=…` | Authenticated verification URL used by the default email notification. |
| `DELETE /api/auth/user/email-change` | Cancels the pending change; returns `data.pending: null`. |

All endpoints require an accepted token guard, and the mutating endpoints require fresh
[password confirmation](api-routes.md#password-confirmation) (`laranail-authkit-password-confirmed`).
They share one limiter, six requests a minute by default
(`laranail.authkit.throttles.email_change`), in addition to the API group limit. Responses use
`status: success`, `data.pending`, and `Cache-Control: no-store`. Validation errors return `422`;
an unconfirmed or lapsed confirmation returns `423` with
`data.reason: password_confirmation_required`; unauthenticated requests return `401`.

The 256-bit random proof expires after `laranail.authkit.email_change.expires_after_minutes`
(default `60`). It is single-use and bound to the account and its original email. A new request
supersedes the previous link. Invalid, expired, cancelled, superseded, foreign-account and replayed
links cannot change the active address. Uniqueness is checked case-insensitively at request and
confirmation; keep a database unique constraint on the application's email column to cover races.
Successful confirmation sets `email_verified_at` when that column exists (or the model implements
`MustVerifyEmail`). Existing-address verification remains a separate flow. Because the address is a
sign-in identifier, confirmation also acts as a credential change: it revokes every issued API
token, deletes the account's other browser sessions, and clears `remember_token` so an old
remember-me cookie cannot restore a session. The current browser's session remains if the change
was confirmed from it. A security notice is sent to the replaced address. Changing or resetting the
password cancels any pending email change.

## Mail and client integration

Configure Laravel mail delivery and a persistent, shared cache across application nodes. Pending
changes are encrypted in the default cache with a hashed proof; no user-table migration is needed.
Cache loss or an application encryption-key change invalidates pending requests; request another
link. Account-row locks serialize changes for the same account on server databases.

For a browser or mobile frontend, set `laranail.authkit.email_change.verification_url` to a trusted
application page containing `{token}`, for example `https://app.example.com/email-change?token={token}`.
That page authenticates the requesting account and posts the proof to the verification endpoint.
The default link points to the authenticated API GET endpoint; a browser click alone does not
supply an API bearer token. Avoid logging proof URLs or forwarding them to third-party analytics.
When the core API is disabled, configure this URL and provide your own authenticated routes.

Browser packages may inject `Simtabi\Laranail\AuthKit\Services\EmailChange` and call
`request($user, $email)`, `pending($user)`, `confirm($user, $token)` and `cancel($user)` directly.
The caller owns authentication, authorization, CSRF protection and throttling for custom routes.
The service expects a persisted Eloquent user with an email column. The Preset's form integration
is tracked separately in [preset#62](https://github.com/laranail/authkit-preset/issues/62).
See [lifecycle events](events.md) for audit hooks and [password updates](password-updates.md) for
changing account credentials.

## Which addresses are free

An email change is refused when another row of the user's table holds the address, soft-deleted
rows included. Where addresses are unique within a narrower set, bind your own answer, and make
the database's unique index match it:

```php
$this->app->bind(EmailAvailabilityInterface::class, TeamEmailAvailability::class);
```

---

[← Docs index](../README.md#documentation)
