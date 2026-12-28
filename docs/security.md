# Security

Review the published `config/laranail/authkit.php` before production. Set the intended guard and user model, keep credential rate limits enabled, and configure HTTPS, secure session cookies, CSRF protection, trusted hosts/proxies, and a working mail transport in the consuming Laravel application.

Auth Kit's implemented safeguards are a [NIST SP 800-63B-4 password policy](passwords.md); [security notices](#security-notices) when a way of signing in changes; credential throttling by email, IP, and guard; durable [account lockout](account-lockout.md), on by default, with decoy tracking for unknown identifiers so locked responses do not reveal whether an account exists; optional [suspicious login detection](suspicious-login.md), which retains only keyed digests of the address and client string and makes no network call; session regeneration on login; session invalidation and CSRF-token regeneration on logout; reset/password-change revocation of personal tokens; and the end of every other session after a password change or reset. They complement—not replace—Laravel's application and deployment security configuration. [Standards](standards.md) maps them to NIST SP 800-63B-4 and OWASP ASVS 5.0, item by item, and names what the application still owns. Social account-linking safeguards are provided by [`laranail/authkit-social-login`](https://github.com/laranail/authkit-social-login); see its [social login guide](https://github.com/laranail/authkit-social-login/blob/main/docs/social-login.md).

## The second factor is not one strength

The three methods do not defend equally, and the docs say so rather than leaving a reader to assume
`email` is TOTP's equal.

**TOTP** proves possession of a secret that never travels. It is the strongest of the three and the
only one with no delivery channel to attack.

**Email** proves that a mailbox receives what the server sent. Set against the common case — a
leaked or reused password, without mailbox access — that is a real defence, and it is why it is
offered. But the mailbox is already the root of the password-reset flow, so anyone who can read it
can already take the account by resetting the password: as a *second* factor it adds no assumption
the account did not already rest on. Enrol it where the alternative is no second factor at all, not
where TOTP is available.

**SMS** adds a large new assumption — SIM swap and SS7 interception — and is the only method whose
delivery costs money per message. Both enrolment and any channel for it are off by default.

A recovery code completes any method's challenge, which is necessary rather than generous: disabling
a factor requires factor proof, so without it an account whose mailbox or number is gone could never
disable the factor locking it out.

**Rotating `APP_KEY` invalidates every outstanding code**, because the stored digest and the
identifier are both keyed with it. That matches what key rotation already does to a stored TOTP
secret, and it fails closed: codes stop verifying rather than start verifying for the wrong account.

## Pre-registered accounts

An account registered in somebody else's address cannot keep a way in once that address's owner
arrives. The first proof of an unverified account's mailbox removes every way into it its registrant
could have added, and none can be added before the address is verified. See
[pre-registered accounts](pre-registered-accounts.md).

## Security notices

An account's holder is emailed when a way of signing in to it changes, so the holder of a hijacked
account hears about it from the change itself. NIST SP 800-63B-4 asks for this when an authenticator
is bound or removed and when an account is recovered. On by default:

| Change | Sent to |
| --- | --- |
| Password changed, or reset | the account |
| Email address changed | **the previous address**, which is the one its holder still reads if the change was not theirs |
| Two-factor turned on or off | the account |
| Recovery codes regenerated, or one spent | the account |
| Passkey added or removed | the account |
| A provider such as Google linked or unlinked (sent by authkit-social-login) | the account |

A notice names the change and nothing else: no address, client or code. It is sent after the change
is made, and a mail transport that fails is reported to the application's exception handler while
the change stands, because failing the request would tell someone whose password did change that it
had not. A user model without Laravel's `Notifiable` trait is skipped.

An application that sends its own notices turns these off:

```env
AUTHKIT_SECURITY_NOTICES_ENABLED=false
```

Every notice is `Simtabi\Laranail\AuthKit\Notifications\AccountSecurityChanged`, carrying a
`SecurityChange` case; the [events](events.md) behind them stay available to listeners either way.

## A stacked route throttle does not do what it reads like

For a guest, `ThrottleRequests::resolveRequestSignature()` is `sha1($domain . '|' . $ip)` — neither
the route nor the limit is in it. So every guest route in a group shares one counter, and a route
that adds its own `throttle` on top of the group's spends two hits per request against that shared
budget. Measured on Laravel 13.44.1, `POST /two-factor/challenge` behind `api` + `throttle:60,1` +
`throttle:5,1` refused the **second** code attempt.

Every route throttle this package sets is therefore a named limiter with an explicit `by()` key, budgeted in `laranail.authkit.throttles` (see [API routes](api-routes.md#throttles)). When adding a rate limit
to a route of your own, prefer a named limiter for the same reason — and do not read a bare
`throttle:n,1` beside a group throttle as a per-route limit of `n`.

Turnstile support is opt-in:

```env
AUTHKIT_TURNSTILE_ENABLED=true
TURNSTILE_SITE_KEY=
TURNSTILE_SECRET_KEY=
```

The configured challenge input is `cf-turnstile-response`. The rule is applied during Auth Kit user creation; attach `ValidateTurnstile` or `TurnstileRule` deliberately to other application-owned endpoints. Protect only routes where a challenge is appropriate, verify the callback server-side, and never treat the browser response as sufficient on its own.

**The challenge applies to browser routes only, and that includes leaving the API registration endpoint unprotected.** `AuthKit::turnstileRules()` returns no rules unless the current route's middleware contains `web`, because Turnstile is a browser widget an API client cannot solve — challenging `POST {prefix}/register` would reject every legitimate API registration. Enabling Turnstile therefore does **not** put a challenge on the API surface. If that surface is reachable by bots, protect it by other means: keep the API disabled (`laranail.authkit.api.enabled`), tighten its rate limits, or require an application-issued credential before registration.

One-time codes are stored as HMAC-SHA256 of the identifier and the code, keyed with `APP_KEY` —
a hash, not encryption, so a database copy plus the key does not yield live codes, and a code
issued to one identifier never validates for another. Rotating `APP_KEY` invalidates every live
code, because `APP_PREVIOUS_KEYS` is deliberately not consulted; codes live minutes, so this is
cheap. Guesses are bounded per code by `max_attempts`, and a code is consumed by a single
conditional delete so two concurrent requests cannot both succeed with it. **The budget is per
code, and issuing a new one starts a fresh count, so limiting how often a code may be requested is
the application's job** — see [one-time codes](one-time-codes.md).

TOTP two-factor authentication is opt-in. It encrypts TOTP and recovery secrets, rate-limits challenges, consumes recovery codes once, and relies on Fortify's replay-aware provider. Review the [TOTP guide](two-factor-authentication.md) before enabling it. Also review the [passkey origin requirements](passkeys.md#relying-party-and-browser-client) before deploying passkeys. See [configuration](configuration.md) for feature and guard settings, and [testing](testing.md) for validation guidance.

---

[← Docs index](../README.md#documentation)
