# API routes

These routes ship with `laranail/authkit`, so an API-only or Filament consumer installs the core
alone and has them — no Blade scaffolding required.

With the default Sanctum token driver, the consuming model must use Sanctum's `HasApiTokens` trait
and the `personal_access_tokens` migration must be installed; `laranail/authkit-preset`'s installer
does both if you are using it. An OAuth package can register another guard and issuer; AuthKit OAuth
adds Passport as an accepted bearer-token guard without changing the Sanctum default.
The routes are registered when `laranail.authkit.api.enabled` is true; their default prefix is
`/api/auth` and middleware is `api` plus `throttle:60,1`. The API routes do not render preset Blade views, create a browser session, run the preset CAPTCHA middleware, or replace a client application's authorization policy.

## Endpoints

| Method and path                                  | Feature            | Protection                             | Result                                                                                 |
|--------------------------------------------------|--------------------|----------------------------------------|----------------------------------------------------------------------------------------|
| `POST /api/auth/register`                        | Registration       | Guest; `throttle:10,1`                 | `201` with `status`, `data.token`, and `data.user`.                                    |
| `POST /api/auth/login`                           | Login              | Guest; `throttle:10,1`                 | `200` with token and user; enrolled TOTP accounts receive `202` with a challenge, invalid credentials return `422`, throttling and enabled account lockout return `429`. |
| `POST /api/auth/logout`                          | Logout             | configured token guards               | Revokes the current token.                                                             |
| `POST /api/auth/email/verification-notification` | Email verification | configured token guards, `throttle:6,1` | Sends a verification notification.                                                   |
| `GET /api/auth/email/verify/{id}/{hash}`         | Email verification | configured token guards, signed, `throttle:6,1` | Completes verification.                                                       |
| `POST /api/auth/forgot-password`                 | Password reset     | Guest; `throttle:10,1`                 | Sends a reset link through Laravel's password broker.                                  |
| `POST /api/auth/reset-password`                  | Password reset     | Guest; `throttle:10,1`                 | Validates the token and resets the password.                                           |
| `PUT /api/auth/user/password`                    | Password updates   | configured token guards               | Uses AuthKit's password-update action.                                                |
| `DELETE /api/auth/user` | Account deletion | configured token guards, current password, `throttle:6,1` | `204`; deletes the authenticated account and cleans up authentication data. See [account deletion](account-deletion.md). |
| `PUT /api/auth/user/profile-information`         | Profile management | configured token guards               | Uses AuthKit's profile-update action.                                                 |

### Account lockout

Account lockout is on by default and enforced across login and new token issuance.
JSON login returns `429` and `status: locked`; this differs from request throttling. A lock that
lasts until a password reset answers `data.retry_after: null` and no `Retry-After`; a timed lock
answers both with its seconds. See [account lockout](account-lockout.md) for recovery and authorized
clearing.

### Verified email change

The profile feature also exposes pending email request, status, verification and cancellation
endpoints. The active address stays unchanged until the new address is verified. See
[profile management](profile-management.md) for paths, payloads and frontend mail-link integration.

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

The challenge endpoint and the code endpoint use **named** limiters with their own keys —
`authkit-two-factor-challenge` (10 a minute per address) and `authkit-one-time-code-send` (5 a
minute per account), both configurable. The other management endpoints carry `throttle:10,1`.

> **A bare `throttle:n,1` on a route does not limit that route.** For a guest,
> `ThrottleRequests::resolveRequestSignature()` is `sha1($domain . '|' . $ip)` — it contains neither
> the route nor the limit — so every guest route in the group shares one counter, and a route that
> stacks its own `throttle` on the group's spends two hits per request against that shared budget.
> Measured on Laravel 13.44.1 with `api` + `throttle:60,1` + `throttle:5,1`, the **second** request
> to the challenge endpoint answered 429. The two code routes above were moved to named limiters
Every throttle this package puts on a route carries a **key of its own** -- either a named limiter,
whose `by()` sets the key, or `ThrottleRequests`' third argument, which is a key prefix
(`throttle:10,1,authkit-register:`).

That is not decoration. A bare `throttle:10,1` does not limit the route it is written on: for a
guest, `resolveRequestSignature()` is `sha1($route->getDomain() . '|' . $request->ip())`, which
contains neither the route nor the limit, and for an authenticated request it is the user identifier
alone. So the route's own throttle shared one counter with the group's `throttle:60,1`, every other
route in the group shared it too, and each request spent a hit of each -- the effective limit was
lower than the number written and was consumed by traffic to unrelated endpoints. Measured on the
two-factor challenge route before it moved to a named limiter: the **second** attempt answered 429
against a configured five.

One key is shared on purpose. `PUT /user/profile-information` uses the email-change key, because
`UpdateProfileInformationRequest` accepts `email` and so that endpoint can change the same address;
separate counters would let a caller spend one capability's budget twice.
`tests/Architecture/RouteThrottleTest.php` holds that as its one declared share, names the exact
routes allowed to use it, and fails on a bare throttle or an undeclared share.

Enrollment controls route availability for the management endpoints; a confirmed enrolled user's
login still requires a factor even if the flag was subsequently disabled. See
[Two-factor authentication](two-factor-authentication.md).

Register, login and logout are always present when the API is enabled; the rest follow the Fortify-style feature list in `laranail.authkit.fortify.features`, so removing `reset-passwords` removes the two password endpoints. `POST /register` and `POST /login` carry both the API group's `throttle:60,1` and their own
`throttle:10,1`, which share one counter — see the note above. Authentication failures from the login action return `422`; rate-limit responses return `429`.

Send an issued token as `Authorization: Bearer <token>`. A plaintext token is returned only at registration or login; store it using the client platform's secure mechanism, never log it, and remove it when logout succeeds. Issued tokens are scoped and time-limited by default rather than wildcard and eternal: `laranail.authkit.tokens.abilities` sets the scope and `expires_after_minutes` the lifetime, and a caller may narrow either per token. A wildcard token can do anything its owner can, so a leaked one is a full account compromise rather than a bounded one.

Change the prefix with `AUTHKIT_API_PREFIX` and adjust `laranail.authkit.api.middleware` for application-wide API policy. Route names carry the `laranail-auth-api.` prefix, since route names are a flat global registry; `AUTHKIT_API_ROUTE_NAME_PREFIX` changes it. Passkey ceremonies remain browser/session flows, not API token authentication. Web URLs and rendered views are documented by `laranail/authkit-preset`.

---

[← Docs index](../README.md#documentation)
