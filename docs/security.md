# Security

Review the published `config/laranail/authkit.php` before production. Set the intended guard and user model, keep credential rate limits enabled, and configure HTTPS, secure session cookies, CSRF protection, trusted hosts/proxies, and a working mail transport in the consuming Laravel application.

Auth Kit's implemented safeguards are credential throttling by email, IP, and guard; optional durable [account lockout](account-lockout.md); optional [suspicious login detection](suspicious-login.md), which retains only keyed digests of the address and client string and makes no network call; session regeneration on login; session invalidation and CSRF-token regeneration on logout; reset/password-change revocation of personal tokens; and password-change invalidation of other compatible guard sessions. They complement—not replace—Laravel's application and deployment security configuration. Social account-linking safeguards are provided by [`laranail/authkit-social-login`](https://github.com/laranail/authkit-social-login); see its [social login guide](https://github.com/laranail/authkit-social-login/blob/main/docs/social-login.md).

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
