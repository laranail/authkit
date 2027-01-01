# Two-factor authentication

Auth Kit supports TOTP through standard `otpauth` enrollment URIs. Authenticator apps such as 1Password and Google Authenticator can scan the setup QR code or accept the displayed secret manually.

This is the time-based code an authenticator app derives from a shared secret — nothing is sent
to the user. For a code the server issues and the application delivers, see
[one-time codes](one-time-codes.md).

## The three methods

One factor is active per account, named by the `two_factor_method` column.

| Method | What it proves | Enrolment | Default |
|---|---|---|---|
| `totp` | The user holds a secret the server generated | A code from the authenticator app | On |
| `email` | A mailbox receives what the server sent | A code sent to that mailbox | Off |
| `sms` | A phone number receives what the server sent | A code sent to that number | Off |

`laranail.authkit.two_factor.methods.*` gates **enrolment**, and nothing else. Switching a method
off stops new enrolments; it does not waive a factor an account has already confirmed, and
`TwoFactorAuthentication::enabled()` deliberately reads no configuration at all. A flag that could
waive an enrolled factor would turn the second factor off for every account using it, which is why
that is pinned by a test rather than left to a comment.

Email is the weakest of the three and is worth switching on deliberately rather than by default:
see [security](security.md).

## Enable

An account whose user model implements `MustVerifyEmail` cannot enrol until its address is
verified; `beginTotp()` and `beginChannel()` answer `403` until it is. See
[pre-registered accounts](pre-registered-accounts.md).

`php artisan migrate` adds the columns. With `AUTHKIT_RUN_MIGRATIONS=false`, publish the
migration first:

```sh
php artisan vendor:publish --tag=laranail::authkit-two-factor-migrations
php artisan migrate
```

For an API-only Auth Kit installation, set `laranail.authkit.two_factor.enabled` to `true` in the published Auth Kit config. The preset enables this core setting when `Features::twoFactorAuthentication()` is present in the preset feature list. The installer accepts `--two-factor-authentication`.

On a table created by the [base migration](base-user.md) the columns already exist and the migration changes nothing. Elsewhere, the migration adds `two_factor_method` (`none`, `totp`, `email` or `sms`, default `none`), the encrypted TOTP secret and recovery-code columns, and a confirmation timestamp. Configure `laranail.authkit.two_factor.table` if the authentication model uses a table other than `users` before running the migration.

## Other first factors stop at the challenge too

A sign-in that is not a password stops at the same challenge. Over the API,
`Actions\StartTwoFactorChallenge::execute($user, $guard)` caches the challenge, sends a code for an
email or SMS factor, and returns the `data` of the `202 mfa_required` response the password sign-in
gives; authkit-social-login's provider sign-in uses it. In the browser, a first factor stores the
pending sign-in under `AuthKit::TWO_FACTOR_PENDING` (`user_id`, `guard`, `remember`) and redirects to
authkit-preset's challenge page.

## Requiring a second factor

Two-factor is optional per account unless the application requires it:

```env
AUTHKIT_TWO_FACTOR_REQUIRED=true
```

That is NIST SP 800-63B-4's AAL2: every sign-in uses two factors. Which level an application needs
is its own risk decision.

To require it of one guard's users only, call `requireTwoFactor()` inside
[`registerGuard()`](extending.md#security-policy-per-guard).

Requiring a factor:

- **turns two-factor on**, so enrolment is always reachable;
- **guards the package's own account routes** -- password, profile, email change and deletion -- with
  the `laranail-authkit-two-factor` middleware. A token issued on a password alone can still enrol a
  factor and sign out, and nothing else. The refusal is a 403 whose JSON carries a `status` a client
  can branch on: `two_factor_enrolment_required` before enrolment, `mfa_required` when the token has
  not answered the factor. After enrolling, sign in again to answer the challenge;
- **lowers the password minimum to 8 characters**, NIST's minimum for a password that is always one
  of two factors. See [Passwords](passwords.md).

Put the same middleware on the application's own routes, or on a whole group, for AAL2 across the
application:

```php
Route::middleware(['auth:sanctum', 'laranail-authkit-two-factor'])->group(function (): void {
    // ...
});
```

## Enrol a delivered code

Send the method with the current password:

```http
POST /api/auth/user/two-factor
{ "password": "...", "method": "email" }
```

```json
{ "status": "success",
  "data": { "method": "email", "destination_hint": "a**@example.com",
            "code_expires_in": 600, "resend_available_in": 60 } }
```

A code goes to the destination; `POST /api/auth/user/two-factor/confirm` with it completes the
enrolment and returns the recovery codes once. Until that confirmation the factor is inert, exactly
as an unconfirmed TOTP secret is. `method` is optional and absent means `totp`, so a client written
against the earlier API keeps working unchanged.

Resend with `POST /api/auth/user/two-factor/code` while an enrolment or step-up is under way. There
is no separate invalidation: issuing a code replaces the identifier's previous one, so a resend is
idempotent by construction.

A refusal is `422`, not `500`, and leaves no trace — the destination and the channel are checked
before the method is written, so a refused enrolment does not leave the account reporting a method
it does not have. Three distinct refusals:

| Cause | `errors.method` says |
|---|---|
| The method is switched off for enrolment | That two-factor method is not available |
| The account has no value in the destination attribute | No destination is configured for this method |
| No channel is registered for the method | No delivery channel is configured for this method |

### Destinations are the application's columns

`email` reads the account's `email`; `sms` reads `phone`. Both are configurable as
`laranail.authkit.two_factor.destinations.*`, and **Auth Kit ships no migration for either** — the
application owns its users table, its columns and their validation, the same reasoning
`login.identifiers` already states. The package's own test harness adds a `phone` column, which is
what keeps that honest: if the package ever started creating it, the suite would stop being evidence
that it does not.

### No SMS channel ships

`Channels\MailOneTimeCodeChannel` is registered as `mail`. Nothing is registered for `sms`:
register your own against `Contracts\OneTimeCodeChannelRegistryInterface`, as
[one-time codes](one-time-codes.md) shows. Until one is registered, `sms` enrolment refuses with
`422` — it does not fall back to email, and it never reports a code sent.

## Browser flow

The preset provides account setup at `/auth/user/two-factor` and gates password sign-in with an authenticator or recovery-code challenge for accounts whose method is `totp`. Setup secrets remain inactive until a valid code confirms enrollment. Recovery codes are shown once and each can be used once. Send the complete 21-character
alphanumeric value, including its separator; client inputs must accept text rather than numeric-only values.

Apply the `laranail-authkit-two-factor` middleware to routes that must require an enabled factor and successful verification in the current browser session:

```php
Route::middleware(['auth', 'laranail-authkit-two-factor'])->group(function () {
    // Sensitive routes
});
```

> The bare `two-factor` alias is a deprecated alias of `laranail-authkit-two-factor`. It enforces
> the same checks and logs one warning per process naming the replacement. Middleware aliases live
> in one flat map, so a bare name collides with any other package or application alias of the same
> name. The earliest release that could remove it is the next minor after 0.1.

## API flow

When the account has confirmed TOTP enrollment, `POST /api/auth/login` returns HTTP 202 with `status: mfa_required`, a short-lived `challenge_token`, and `expires_in`. Submit that token with the user's TOTP or recovery code to `POST /api/auth/two-factor/challenge`; only a successful challenge returns a bearer token from the configured issuer (Sanctum by default). Failed attempts are throttled and count toward account lockout, a challenge is invalidated once its own attempt cap is reached, and challenges expire after five minutes by default. A successful verification clears partial lockout failures and the account verification budget.

Authenticated clients can inspect `GET /api/auth/user/two-factor`, start enrollment with `POST /api/auth/user/two-factor` (send the current `password`), confirm with `POST /api/auth/user/two-factor/confirm`, disable with `POST /api/auth/user/two-factor/disable`, and replace recovery codes with `POST /api/auth/user/two-factor/recovery-codes`. Enrollment confirmation returns the recovery codes once; disable and recovery-code replacement require a current TOTP or unused recovery code.

API tokens issued after the challenge carry the `two-factor:verified` ability or scope. The
`laranail-authkit-two-factor` middleware checks this exact ability or scope (not wildcard matching)
and confirms that TOTP remains enabled. Accounts with method `none` retain the existing
password-only login response.

### The challenge body carries the method

For a channel factor the 202 also carries where the code went, so a client need not ask:

```json
{ "status": "mfa_required",
  "data": { "challenge_token": "...", "expires_in": 300, "method": "email",
            "destination_hint": "a**@example.com",
            "code_expires_in": 600, "resend_available_in": 60 } }
```

For `totp` only `method` is present — the other three keys are **absent rather than null**, because
nothing is sent.

The code is sent after the challenge is cached, never before, so a delivery failure cannot stop the
challenge existing. A failure also leaves the channel keys out of the body rather than reporting the
reason: that would tell an unauthenticated caller about the account's delivery state. The reason
reaches the application through `OneTimeCodeDeliveryFailed` instead, and a recovery code always
completes the challenge.

**`POST /api/auth/two-factor/challenge` is registered whatever `two_factor.enabled` says.** Only the
five `/user/two-factor*` management routes are behind that flag. The login response asks
`enabled()` and nothing else, so an enrolled account is challenged regardless — and with the flag
gating the challenge route, a core-only install answered 202 with a challenge token addressed to a
route that did not exist. That failed closed rather than open, but it was a dead end the user could
not escape.

### Single-use enforcement needs a lock-capable cache {#single-use-enforcement-needs-a-lock-capable-cache}

A recovery code or login challenge is consumed by a read, verification and write/delete sequence.
To stop two concurrent requests from both succeeding with one credential, that sequence runs under
an atomic cache lock. Laravel's `array`, `database`, `file`, `redis` and `memcached` stores are
lock providers; `apc`, `session` and `storage` are not.

On a store that cannot lock, Auth Kit fails closed by default: confirmation, challenge verification
and identity-link consumption refuse with `SingleUseLockException`, leaving the code or challenge
unconsumed, and `POST /api/auth/two-factor/challenge` answers `503` rather than issuing a token.
Run `php artisan laranail::authkit.doctor` to check the configured store. The explicit
`laranail.authkit.single_use.require_lock=false` (`AUTHKIT_SINGLE_USE_REQUIRE_LOCK=false`) opt-out
restores the unlocked fallback, but accepts that concurrent reuse may succeed.

### Attempts are bounded four ways

| Bound | Scope | Setting |
|---|---|---|
| The code's own attempt budget | One code | `one_time_codes.max_attempts` |
| The challenge's attempt cap | One challenge token, across addresses | `two_factor.challenge_max_attempts` |
| The account's verification budget | The account, across resends | `one_time_code.verify_max_attempts` |
| The route limiter | The caller's address | `two_factor.challenge_attempts_per_minute` |

Failed TOTP, channel-code and recovery-code proofs are also recorded against the account's
[lockout counter](account-lockout.md) by `TwoFactorAuthentication::verifyChallenge()`, the shared
seam the API and browser preset both call. A success clears partial failures and the account's
verification budget; a locked account is refused before the proof is checked. The per-challenge cap
lives with the cached challenge, so guesses spread across IP addresses share one count and the
token is removed as soon as the cap is reached.

The account verification budget is not redundant. Issuing a code deletes the previous row, which
resets *its* attempt counter — so without a budget that lives outside the code row, five wrong
guesses, a resend and five more is unbounded. The route limiter is per-address and does not bound
it either.

TOTP verification delegates to Fortify's provider, which applies its configured verification window and replay cache. authkit also records every accepted code itself, for the length of that window, with an atomic write that is not wrapped in `rescue()`: Fortify's own record is skipped when its cache fails, and this one turns that failure into an exception on the challenge instead of a replayable code. Keep the application encryption key secure and stable because it protects stored TOTP and recovery secrets.

---

[← Docs index](../README.md#documentation)
