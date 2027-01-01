# API routes

These routes ship with `laranail/authkit`, so an API-only or Filament consumer installs the core
alone and has them — no Blade scaffolding required.

With the default Sanctum token driver, the consuming model must use Sanctum's `HasApiTokens` trait.
`php artisan migrate` creates the `personal_access_tokens` table when Sanctum's own migration has not;
see [Installation](installation.md). An OAuth package can register another guard and issuer; AuthKit OAuth
adds Passport as an accepted bearer-token guard without changing the Sanctum default.
The routes are registered when `laranail.authkit.api.enabled` is true; their default prefix is
`/api/auth` and middleware is `api` plus `throttle:60,1`. The API routes do not render preset Blade views, create a browser session, run the preset CAPTCHA middleware, or replace a client application's authorization policy.

## Endpoints

| Method and path                                  | Feature            | Protection                             | Result                                                                                 |
|--------------------------------------------------|--------------------|----------------------------------------|----------------------------------------------------------------------------------------|
| `POST /api/auth/register`                        | Registration       | Guest; [throttled](#throttles)         | `201` with `status`, `data.token`, and `data.user`; `403` with `registration_closed` when the [registration policy](registration.md#who-may-register) refuses. `name` and `password_confirmation` are required unless [the settings](registration.md#what-the-form-asks-for) say otherwise. |
| `POST /api/auth/login`                           | Login              | Guest; [throttled](#throttles)         | `200` with token and user; enrolled TOTP accounts receive `202` with a challenge, invalid credentials return `422`, throttling and enabled account lockout return `429`. |
| `POST /api/auth/logout`                          | Logout             | configured token guards               | Revokes the current token.                                                             |
| `POST /api/auth/email/verification-notification` | Email verification | configured token guards, [throttled](#throttles) | Sends a verification notification.                                                   |
| `POST /api/auth/email/verification-code` | Email verification | configured token guards, [throttled](#throttles) | `202` with `destination_hint`, `code_expires_in` and `resend_available_in`: emails a code to the address being verified. |
| `POST /api/auth/email/verify/code` | Email verification | configured token guards, [throttled](#throttles) | Verifies the address with `code`, as the signed link does. Dispatches `Verified`. |
| `GET /api/auth/email/verify/{id}/{hash}`         | Email verification | configured token guards, signed, [throttled](#throttles)` | Completes verification.                                                       |
| `POST /api/auth/forgot-password`                 | Password reset     | Guest; [throttled](#throttles)         | Sends a reset link through Laravel's password broker.                                  |
| `POST /api/auth/reset-password`                  | Password reset     | Guest; [throttled](#throttles)         | Validates the token and resets the password.                                           |
| `PUT /api/auth/user/password`                    | Password updates   | configured token guards               | Uses AuthKit's password-update action.                                                |
| `GET /api/auth/user/password` | Password updates | configured token guards | Whether the holder chose the password, whether a change is required, and with `passwords.history` on, when it changed. See [passwords](passwords.md#when-the-password-changed). |
| `DELETE /api/auth/user` | Account deletion | configured token guards, current password, [throttled](#throttles) | `204`; deletes the authenticated account and cleans up authentication data. See [account deletion](account-deletion.md). |
| `PUT /api/auth/user/profile-information`         | Profile management | configured token guards, fresh password confirmation, [throttled](#throttles) | Uses AuthKit's profile-update action, which starts a verified email change when the address differs. |
| `GET /api/auth/user/username` | Profile management | configured token guards | The current handle, when it may next change, and with `usernames.history` on, when it changed. Never the earlier handles. See [usernames](usernames.md#reading-the-status). |

### Account, tokens and sessions

| Method and path | Protection | Result |
| --- | --- | --- |
| `GET /api/auth/user` | configured token guards | `200` with `data.user`, presented as every other endpoint presents it ([below](#the-user-in-a-response)). Not behind the two-factor gate, so a client that still has to enrol can read it. |
| `GET /api/auth/user/confirm-password` | configured token guards, [throttled](#throttles) | `data.confirmed` and `data.expires_in` for the credential making the request. |
| `POST /api/auth/user/confirm-password` | configured token guards, [throttled](#throttles) | Checks `password`, or a `code` from the route below, and records a confirmation; see [password confirmation](#password-confirmation). |
| `POST /api/auth/user/confirm-password/code` | configured token guards, [throttled](#throttles) | `202` with `destination_hint`, `code_expires_in` and `resend_available_in`: emails a code that confirms in place of the password. |
| `GET /api/auth/user/tokens` | account routes, [throttled](#throttles) | `data.tokens`: each token's `id`, `name`, `abilities`, `last_used_at`, `expires_at`, `created_at` and whether it is the `current` one. Sanctum only. |
| `DELETE /api/auth/user/tokens/{token}` | account routes, [throttled](#throttles) | `204`; revokes one of the account's own tokens. Another account's token id answers `404`, as a missing one does. Sanctum only. |
| `DELETE /api/auth/user/tokens/others` | account routes, fresh password confirmation, [throttled](#throttles) | `data.revoked`; revokes every token but the one making the request. Sanctum only. |
| `GET /api/auth/user/sessions` | account routes, [throttled](#throttles) | `data.sessions`: each browser session's `handle`, `ip_address`, `user_agent`, `last_active_at` and `is_current_device`, never its session id. `data.supported` is `false` unless the session driver is `database`. |
| `DELETE /api/auth/user/sessions` | account routes, fresh password confirmation, [throttled](#throttles) | `data.signed_out`; signs out the sessions named in `handles` (1 to 50 of the listed handles), never the current one, and cycles the remember token so a signed-out browser cannot come back through its cookie. Another account's handle signs out nothing. |
| `DELETE /api/auth/user/sessions/others` | account routes, current `password`, [throttled](#throttles) | `data.signed_out`; deletes the other sessions and re-hashes the same password, which stops every remember-me cookie. |

"Account routes" are the configured token guards plus the two-factor gate when
`two_factor.required` is on. The token routes are registered only when `tokens.driver` is `sanctum`;
another driver keeps its tokens elsewhere. Revoking tokens dispatches `TokensRevoked` with scope
`one` or `others`.

### Session lock

Lock a token without signing it out, read the lock, and unlock it with the password. While locked,
every route behind `laranail-authkit-unlocked` answers `423 session_locked`; past the absolute
lifetime, `401 session_expired`. See [session lock, lifetime and limits](sessions.md).

| Method and path | Result |
| --- | --- |
| `GET /api/auth/user/lock` | `locked`, `idle_lock_minutes`, `locks_in`, `expires_in`. |
| `POST /api/auth/user/lock` | Locks this token now. |
| `POST /api/auth/user/unlock` | Unlocks it with `password`, or `code` for an account with no password; a wrong password counts toward account lockout, a wrong code against the code budget. |
| `POST /api/auth/user/unlock/code` | `202`: emails a password-confirmation code to unlock with, from where a locked client can still reach. |

### Passwordless sign-in

Off unless `passwordless.enabled` is on. Both are guest routes, and neither says whether an account
exists; see [sign-in by one-time code](passwordless-login.md) for bodies, results and why.

| Method and path | Result |
| --- | --- |
| `POST /api/auth/passwordless/start` | Always `202` with a `challenge_token`, registered or not. |
| `POST /api/auth/passwordless/verify` | `200` with a token, `202 mfa_required` when a factor is enrolled, `422` otherwise. |

### Passkeys

With `passkeys` in `laranail.authkit.fortify.features`, the API registers the passkey ceremonies for
a token client: `POST /passkeys/login/options` and `POST /passkeys/login` to sign in, and
`/user/passkeys` to list, register, rename and remove. Registering and removing need a fresh
[password confirmation](#password-confirmation). See [passkeys over the token API](passkeys.md#over-the-token-api)
for bodies and results.

### Password confirmation

A browser confirms its password into its session, as Laravel's `password.confirm` does. A token
client has no session, so `POST /api/auth/user/confirm-password` records the confirmation against
the token that sent it: confirming with a phone's token does nothing for a laptop's. It stays fresh
for `password_confirmation.timeout_seconds` (three hours by default).

An account with no password of its own -- one a provider sign-in created -- confirms with a code
instead. Only such an account may: one with no password hash, or one laranail/password records as
never having chosen its password. Every other account, including one with nothing recorded, is
answered `422` at both routes (and at unlock), unless
`password_confirmation.restrict_email_code` is `false`. `POST /api/auth/user/confirm-password/code` emails one to the account's address, and
`POST /api/auth/user/confirm-password` with `code` records the same confirmation a password would.
The code is bound to this account and this step, so a sign-in or enrolment code is refused here. A
wrong code counts against the account's code-verification budget, never its lockout, so someone who
cannot read the mailbox cannot lock its owner out of password sign-in.

Routes behind the `laranail-authkit-password-confirmed` middleware answer `423` with
`data.reason: password_confirmation_required` once it has lapsed, the status Laravel gives a JSON
client. Add it to your own routes the same way:

```php
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;

Route::delete('/projects/{project}', DestroyProject::class)
    ->middleware(['auth:sanctum', AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE]);
```

A wrong password counts toward [account lockout](account-lockout.md) like a failed sign-in, so a
stolen token cannot be used to guess the password behind it, and a locked account is refused before
the password is checked.

### Account lockout

Account lockout is on by default and enforced across login and new token issuance.
JSON login returns `429` and `status: locked`; this differs from request throttling. A lock that
lasts until a password reset answers `data.retry_after: null` and no `Retry-After`; a timed lock
answers both with its seconds. Unknown identifiers cross the threshold under a keyed decoy lockout,
so the `locked` response is not an account-existence oracle. See
[account lockout](account-lockout.md) for recovery, authorized clearing and the remaining tradeoffs.

### Verified email change

The profile feature also exposes pending email request, status, verification and cancellation
endpoints. The active address stays unchanged until the new address is verified. Starting or
verifying a change, and updating profile information, need a fresh [password confirmation](#password-confirmation);
confirmation revokes all tokens, clears the account's other browser sessions and clears the remember
token. See [profile management](profile-management.md) for paths, payloads, revocation details and
frontend mail-link integration.

### Two-factor endpoints

`POST /api/auth/two-factor/challenge` is registered whenever the API is enabled. The other six are
behind `laranail.authkit.two_factor.enabled`:

| Method and path | Purpose |
| --- | --- |
| `POST /api/auth/two-factor/challenge` | Exchange a login challenge token plus TOTP/recovery code for a full token. |
| `POST /api/auth/user/two-factor/code` | Resend a code for an enrolment or step-up under way. |
| `GET /api/auth/user/two-factor` | Inspect enrollment status using a bearer token. |
| `POST /api/auth/user/two-factor` | Begin enrollment after checking the current password. |
| `POST /api/auth/user/two-factor/confirm` | Confirm enrollment and return recovery codes once. |
| `POST /api/auth/user/two-factor/disable` | Disable enrollment with factor proof. |
| `POST /api/auth/user/two-factor/recovery-codes` | Replace recovery codes with factor proof. |

The challenge endpoint uses `laranail-authkit-two-factor-challenge` (10 a minute per address) and the
code endpoint `laranail-authkit-one-time-code-send` (5 a minute per account); the other management
endpoints share `laranail-authkit-two-factor-management`. A failed challenge proof also counts
toward [account lockout](account-lockout.md), and a challenge token is invalidated after
`two_factor.challenge_max_attempts` failures. See [throttles](#throttles).

## The user in a response

Every endpoint that returns an account (registration, login, the two-factor challenge and sign-in
by code) puts it in `data.user` through one seam, `Contracts\UserPresenterInterface`. The shipped
`Services\UserPresenter` sends the model's own `toArray()`, so the model's `$hidden` and `$appends`
apply, and then removes `password`, `remember_token`, `two_factor_secret` and
`two_factor_recovery_codes` whatever the model says. Fortify's two-factor trait does not hide its
columns, so a model that never listed them would otherwise send them, encrypted, to the client.

To send a different shape from every endpoint at once, bind your own presenter:

```php
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;

$this->app->bind(UserPresenterInterface::class, AccountPresenter::class);
```

## Throttles

Every throttled endpoint names a limiter of its own, which the provider registers. Each counts per
signed-in account, or per client address for a guest, apart from every other endpoint and from the
api group's own `throttle:60,1`. Budgets live in `laranail.authkit.throttles`:

| Limiter | Endpoints | Config key | Default |
| --- | --- | --- | --- |
| `laranail-authkit-register` | `POST /register` | `throttles.register` | 10 a minute |
| `laranail-authkit-login` | `POST /login` | `throttles.login` | 10 a minute |
| `laranail-authkit-password-email` | `POST /forgot-password` | `throttles.password_email` | 10 a minute |
| `laranail-authkit-password-reset` | `POST /reset-password` | `throttles.password_reset` | 10 a minute |
| `laranail-authkit-verification-send` | `POST /email/verification-notification`, `POST /email/verification-code` | `throttles.verification_send` | 6 a minute |
| `laranail-authkit-verification-verify` | `GET /email/verify/{id}/{hash}`, `POST /email/verify/code` | `throttles.verification_verify` | 6 a minute |
| `laranail-authkit-two-factor-management` | `/user/two-factor*` | `throttles.two_factor_management` | 10 a minute |
| `laranail-authkit-account-deletion` | `DELETE /user` | `throttles.account_deletion` | 6 a minute |
| `laranail-authkit-email-change` | `/user/email-change*`, `PUT /user/profile-information` | `throttles.email_change` | 6 a minute |
| `laranail-authkit-password-confirmation` | `/user/confirm-password` | `throttles.password_confirmation` | 6 a minute |
| `laranail-authkit-token-management` | `/user/tokens*` | `throttles.token_management` | 10 a minute |
| `laranail-authkit-session-management` | `/user/sessions*` | `throttles.session_management` | 6 a minute |
| `laranail-authkit-passkey-login` | `/passkeys/login*` | `throttles.passkey_login` | 10 a minute |
| `laranail-authkit-passkey-management` | `/user/passkeys*` | `throttles.passkey_management` | 10 a minute |
| `laranail-authkit-session-lock` | `/user/lock`, `/user/unlock` | `throttles.session_lock` | 6 a minute |
| `laranail-authkit-two-factor-challenge` | `POST /two-factor/challenge` | `two_factor.challenge_attempts_per_minute` | 10 a minute, per address |
| `laranail-authkit-passwordless` | `POST /passwordless/start`, `/verify` | `passwordless.attempts_per_minute` | 5 a minute, per address |
| `laranail-authkit-one-time-code-send` | `POST /user/two-factor/code`, `POST /user/confirm-password/code`, `POST /user/unlock/code` | `one_time_code.sends_per_minute` | 5 a minute |

Each `throttles` entry takes `max_attempts` and `decay_minutes`. To change how a limiter keys or
answers, register the same name from the application's own provider, which boots after this one:

```php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Cache\RateLimiting\Limit;

RateLimiter::for('laranail-authkit-login', fn (Request $request) => Limit::perMinute(20)->by($request->ip()));
```

The last three were named `authkit-two-factor-challenge`, `authkit-passwordless` and
`authkit-one-time-code-send`. Those names are still registered and deprecated: an application that
replaced one under its old name keeps its replacement.

One counter is shared on purpose. `PUT /user/profile-information` uses the email-change limiter,
because `UpdateProfileInformationRequest` accepts `email` and so that endpoint can change the same
address; separate counters would let a caller spend one capability's budget twice.

A route's own throttle has to be named, not positional. A bare `throttle:10,1` does not limit the
route it is written on: for a guest, `resolveRequestSignature()` is
`sha1($route->getDomain() . '|' . $request->ip())`, which contains neither the route nor the limit,
so it shares one counter with the group's `throttle:60,1` and with every other route in the group.
Measured on the two-factor challenge route before it moved to a named limiter: the **second**
attempt answered 429 against a configured five. `tests/Architecture/RouteThrottleTest.php` fails on
any throttle that is not a registered `laranail-authkit-*` limiter, and on an undeclared share.

Enrollment controls route availability for the management endpoints; a confirmed enrolled user's
login still requires a factor even if the flag was subsequently disabled. See
[Two-factor authentication](two-factor-authentication.md).

Register, login and logout are always present when the API is enabled; the rest follow the Fortify-style feature list in `laranail.authkit.fortify.features`, so removing `reset-passwords` removes the two password endpoints. `POST /register` and `POST /login` carry both the API group's `throttle:60,1` and their own
limiter, counted separately — see [throttles](#throttles). Authentication failures from the login action return `422`; rate-limit responses return `429`.

Send an issued token as `Authorization: Bearer <token>`. A plaintext token is returned only at registration or login; store it using the client platform's secure mechanism, never log it, and remove it when logout succeeds. Issued tokens are scoped and time-limited by default rather than wildcard and eternal: `laranail.authkit.tokens.abilities` sets the scope and `expires_after_minutes` the lifetime, and a caller may narrow either per token. A wildcard token can do anything its owner can, so a leaked one is a full account compromise rather than a bounded one.

Token abilities and OAuth scopes are enforced on every token-authenticated endpoint. Read-only `GET` endpoints require `user:read`; profile, email-change, email-verification and two-factor management mutations require `user:update-profile`; password update, account deletion, token/session/passkey management and session lock/unlock require `user:update-password`; password confirmation accepts `user:update-password` or `user:update-profile`; logout requires none, since a token may always revoke itself. A wildcard (`*`) token satisfies every requirement, and a token with no abilities is refused with `403` and `data.reason: insufficient_token_abilities`. `two-factor:verified` remains a separate marker checked by the two-factor middleware. Applications can apply the same check to their own routes with `laranail-authkit-token-ability:<ability>` (or `AuthKit::tokenAbilityMiddleware('<ability>')`); it understands both Sanctum token abilities and Passport OAuth scopes.

Change the prefix with `AUTHKIT_API_PREFIX` and adjust `laranail.authkit.api.middleware` for application-wide API policy. Route names carry the `laranail-auth-api.` prefix, since route names are a flat global registry; `AUTHKIT_API_ROUTE_NAME_PREFIX` changes it. Passkey ceremonies remain browser/session flows, not API token authentication. Web URLs and rendered views are documented by `laranail/authkit-preset`.

---

[← Docs index](../README.md#documentation)
