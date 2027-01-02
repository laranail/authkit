# Troubleshooting

## Composer cannot find the package

Merge the full VCS block from [Installation](installation.md) into the application's
`composer.json`, including AuthKit itself. Dependency-level repositories are ignored. Authenticate
Composer to GitHub when a dependency is private. Do not paste credentials into an issue.

## API login or registration fails

Run `php artisan laranail::authkit.doctor` first: it names a missing table, column or trait
directly. Then inspect `php artisan route:list --path=api/auth`, substituting a custom prefix. Check
`AUTHKIT_API_ENABLED`, the guard's provider/model, Sanctum's `HasApiTokens` trait and the token
migration. Send `Accept: application/json`. Validation errors are `422`, throttles are `429`, and
enrolled TOTP accounts return `202` until the challenge is completed. See [API routes](api-routes.md).

## Missing migrations or factor setup

Run `php artisan migrate`, which creates every table the package uses. With
`AUTHKIT_RUN_MIGRATIONS=false`, publish the migrations first; see
[Installation](installation.md#run-your-own-copies-instead). Configure the TOTP table before
migrating a non-`users` authenticatable model. Preserve the application key; changing it
makes encrypted factor secrets unreadable. See [Two-factor authentication](two-factor-authentication.md).

## Recovery code is rejected

Send the whole unused alphanumeric code, including its separator. It is 21 characters, not a
numeric TOTP. A consumed code cannot be reused. Check published client-side validators as well as
the installed backend version.

## Mail or signed links fail

Check the application's mail transport, `APP_URL`, HTTPS/proxy configuration and signed-link route.
The core has no verification-notice Blade page. Use the preset or application-owned browser routes
for email links that users open without a bearer-token client.

## Passkey origin mismatch

Align the HTTPS origin, relying-party ID and allowed origins. Core passkeys are session/browser
flows; a Sanctum token does not replace the browser ceremony. See [Passkeys](passkeys.md).

## A code enrolment refuses with 422

Three distinct causes, each naming itself in `errors.method`:

- **That two-factor method is not available** — `laranail.authkit.two_factor.methods.<method>` is
  false. It gates enrolment only.
- **No destination is configured for this method** — the account has no value in the attribute named
  by `two_factor.destinations.<method>`. Auth Kit ships no migration for those columns; the
  application owns them.
- **No delivery channel is configured for this method** — nothing is registered for the channel
  named by `two_factor.channels.<method>`. No SMS channel ships; register one.

A refusal leaves no trace: the method is not written, so `GET /user/two-factor` still reports the
account's real state.

## Every sign-in fails: the lockout table does not exist

The log reads `laranail/authkit account lockout is on, but its table [authkit_account_lockouts] does
not exist`. [Account lockout](account-lockout.md) is on by default and fails closed without its
table. Run `php artisan migrate`; with `AUTHKIT_RUN_MIGRATIONS=false`, publish the migration first:

```bash
php artisan vendor:publish --tag=laranail::authkit-lockout-migrations
php artisan migrate
```

Or set `AUTHKIT_LOCKOUT_ENABLED=false` until you can. The table name in the message is the configured
one, so a custom `laranail.authkit.lockout.table` shows there.

## A code attempt returns 429 sooner than the configured limit

Read the message. `Too Many Attempts.` is Laravel's route limiter; `Too many attempts. Try again in
N seconds.` is Auth Kit's per-account budget; `This account is temporarily locked…` or `This
account is locked after too many failed sign-in attempts…` is [account lockout](account-lockout.md).
Three different mechanisms with three different remedies; the second lockout message lifts only
with a password reset or change.

If it is the route limiter and the count looks half what you configured, a stacked `throttle` is
likely: see the note in [API routes](api-routes.md).

## A code never arrives

A sign-in code is sent from the queue: check that a worker is running and look in `failed_jobs`.

Check `OneTimeCodeDeliveryFailed` before the mail log. Its `reason` is `no_channel`,
`no_destination`, `transport_failed` or `not_allowed` (an emailed confirmation code for an account
that has a password), which separates a configuration problem from a transport
one. A login challenge deliberately does not report the reason in its response — that would disclose
the account's delivery state to an unauthenticated caller — so the event is where it goes.

## Two-factor challenge or link intent fails: cache store cannot lock

`SingleUseLockException` (or a `503` from `POST /api/auth/two-factor/challenge`) means the configured
cache store is not a Laravel `LockProvider` — commonly `apc`, `session` or `storage` — so the
single-use flow refuses rather than allowing concurrent reuse of a recovery code, challenge or
identity-link token. Run `php artisan laranail::authkit.doctor`; it names the store. Switch
`cache.default` to a lock-capable store (`array`, `database`, `file`, `redis` or `memcached`), or
set `AUTHKIT_SINGLE_USE_REQUIRE_LOCK=false` only if you accept the concurrent-reuse risk.

## Changed configuration has no effect

Clear cached configuration and inspect the namespaced `laranail.authkit` settings. When the preset
is installed, it configures the core's feature list and redirect resolver. Check the preset's
configuration as well as the core's. See [Configuration](configuration.md).

---

[← Docs index](../README.md#documentation)
