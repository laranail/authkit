# Configuration

Publish defaults to `config/laranail/authkit.php`:

```bash
php artisan vendor:publish --tag=laranail::authkit-config
```

All settings below are relative to `laranail.authkit`. Keep the full nested block when changing it:
Laravel's `mergeConfigFrom` merge is shallow.

## Identity and authentication

| Key | Default | Purpose |
| --- | --- | --- |
| `guard` | `web` | Session guard used by credential and Fortify flows. |
| `user_model` | `null` | Optional explicit authenticatable model; otherwise resolved from the configured auth provider. |
| `run_migrations` | `true` | Hand the package's migrations to the migrator, so `php artisan migrate` creates every table. `false` to publish and run your own copies. |
| `rollback.environments` | `['local', 'development', 'dev', 'testing']` | The environments where a rollback of authkit's own migrations is always permitted. Deliberately narrower than laranail/package-tools' default, which also allows `ci`, `e2e`, `sandbox`, `scratch`, `ephemeral` and more: the rows here are accounts, credentials and enrolled factors. Add a name to widen it. Not environment-backed. |
| `rollback.allowed` | `false` | Let `php artisan migrate:rollback` run authkit's own `down()` methods outside `local`, `development`, `dev` and `testing`. They drop the columns holding every enrolled two-factor secret and recovery code, the tables holding issued tokens and passkeys, and -- for the base migrations -- the `users` table. The schema comes back on the next migrate; the rows do not. Take a backup first. |
| `base_migrations.existing` | `move` | What `laranail::authkit.install-base` does with the application's own users, cache and jobs migrations: `move` them aside, `delete` them, or `keep` them. See [base user](base-user.md#what-happens-to-your-existing-files). |
| `login.field` | `email` | Input field containing the login identifier. |
| `login.identifiers` | `['email']` | User columns checked in order; add application-owned `username` when needed. |
| `registration.enabled` | `true` | Whether a password registration may create an account. See [registration](registration.md#who-may-register). |
| `registration.providers` | `null` | Whether a provider sign-in may create one; null follows `registration.enabled`. |
| `registration.require_name` | `true` | Whether registration requires `name`. See [registration](registration.md#what-the-form-asks-for). |
| `registration.confirm_password` | `true` | Whether registration requires `password_confirmation`. |
| `accounts.disabled_attribute` | `null` | User attribute that holds a value while the account is disabled. See [disabled accounts](disabled-accounts.md). |
| `verification.notification` | `Notifications\ConfirmEmail::class` | The class the framework's verification mail is rendered through, applied with `VerifyEmail::toMailUsing()`, so the signed URL still comes from the framework. Must implement `Contracts\VerificationMailInterface`; `null` leaves Laravel's own wording. See [email verification](email-verification.md#notifying-the-reader-yourself). |
| `security_questions.enabled` | `false` | Let an account set security questions. See [security questions](security-questions.md). |
| `usernames.history` | `false` | Keep a row per released username in `authkit_username_history`. See [usernames](usernames.md). |
| `usernames.reserve_days` | `30` | How long a released handle is refused to another account. `0` reserves nothing. |
| `usernames.change_every_days` | `0` | How long an account waits between its own username changes. Reads the publish-only `username_set_at`. |
| `email_change.expires_after_minutes` | `60` | Pending email-change proof lifetime in minutes. |
| `email_change.verification_url` | `null` | Optional frontend URL containing `{token}`; defaults to the authenticated API verification URL. See [profile management](profile-management.md). |
| `identity_linking.intent_ttl_minutes` | `10` | Lifetime of a single-use link attempt. |
| `single_use.require_lock` | `true` | Refuse single-use two-factor codes/challenges and identity-link intents when the configured cache store cannot provide atomic locks (`apc`, `session` and `storage` cannot). Set `AUTHKIT_SINGLE_USE_REQUIRE_LOCK=false` only to accept the concurrent-reuse window on such a store. See [Two-factor authentication](two-factor-authentication.md#single-use-enforcement-needs-a-lock-capable-cache) and [Identity linking](identity-linking.md#why-the-attempt-is-single-use-and-bound). |
| `lockout.enabled` | `true` | Durable account lockout. Needs its migration: sign-in fails closed without the table. |
| `lockout.max_attempts` | `100` | Consecutive failed credential or second-factor proof attempts before account lockout; NIST SP 800-63B-4's ceiling. |
| `lockout.duration_minutes` | `null` | Unset: a lock lasts until the password is reset or changed (NIST). A number makes the lock lift after that many minutes, a departure. |
| `lockout.connection` | `null` | Shared database connection for lockout records. |
| `lockout.table` | `authkit_account_lockouts` | Lockout table, configured before migration. |
| `suspicious_login.enabled` | `false` | Score each successful sign-in, after installing its migration. |
| `suspicious_login.notify` | `true` | Email the account holder when a sign-in is reported. |
| `security_notices.enabled` | `true` | Email the account holder when a password, email address, second factor, recovery code or passkey changes. See [security notices](security.md#security-notices). |
| `suspicious_login.threshold` | `25` | Points at which a sign-in is reported. |
| `suspicious_login.failure_burst` | `3` | Failures within the window that count as a burst. |
| `suspicious_login.failure_window_minutes` | `60` | Window the burst is counted over. |
| `suspicious_login.retain_days` | `90` | Retention `prune()` enforces when called. |
| `suspicious_login.connection` | `null` | Database connection for sign-in attempts. |
| `suspicious_login.table` | `authkit_login_attempts` | Attempts table, configured before migration. |
| `suspicious_login.checks` | three shipped checks | Classes implementing `LoginRiskCheckInterface`. |
| `rate_limit.max_attempts` | `5` | Credential failures allowed per throttle key. |
| `rate_limit.decay_minutes` | `1` | Credential-throttle window. Independent of account lockout. |
| `throttles.<endpoint>.max_attempts` | `10` or `6` | Requests per window for one API endpoint, per account or, for a guest, per address. Endpoints: `register`, `login`, `password_email`, `password_reset`, `verification_send`, `verification_verify`, `two_factor_management`, `account_deletion`, `email_change`, `password_confirmation`, `token_management`, `session_management`, `passkey_login`, `passkey_management`, `session_lock`. See [API routes](api-routes.md#throttles). |
| `throttles.<endpoint>.decay_minutes` | `1` | That endpoint's window. |
| `sessions.idle_lock_minutes` | `null` | Lock a token or session after this many idle minutes, without signing out. See [sessions](sessions.md). |
| `sessions.absolute_lifetime_minutes` | `null` | End a token or session this long after sign-in. |
| `sessions.idle_lock_attribute` | `null` | User attribute holding the account's own idle lock in minutes; only ever shorter than `sessions.idle_lock_minutes`. See [sessions](sessions.md). |
| `sessions.idle_lock_by_account_alone` | `false` | Let that attribute lock an account while `sessions.idle_lock_minutes` is off, a day at most. |
| `sessions.max_per_account` | `null` | Revoke the least recently used tokens (and, with the database session driver, browsers) beyond this many. |
| `sessions.connection`, `sessions.table` | `null`, `authkit_session_states` | Where session state is kept. |
| `settings.store` | `config` | Where an administrator's policy values come from: `config` or `laranail-settings`. See [policy settings](policy-settings.md). |
| `settings.prefix` | `authkit` | The key prefix in laranail/settings. |
| `password_confirmation.timeout_seconds` | `10800` | How long `POST /user/confirm-password` stays fresh for the token or session that made it. See [API routes](api-routes.md#password-confirmation). |
| `password_confirmation.restrict_email_code` | `true` | Only a passwordless account confirms or unlocks with an emailed code. |

See [Account lockout](account-lockout.md), [Login](login.md) and [Identity linking](identity-linking.md) for validation and session rules.

## Passwords

Every new password is checked against these. See [Passwords](passwords.md).

| Key | Default | Purpose |
| --- | --- | --- |
| `passwords.policy` | `nist` | `nist` applies NIST SP 800-63B-4; `application` uses the application's own `Password::defaults()`. |
| `passwords.min_length` | `15` | Minimum while a password can be an account's only factor. Below 8 is refused. |
| `passwords.min_length_with_second_factor` | `8` | Minimum once `two_factor.required` makes every account hold a second factor. |
| `passwords.max_length` | `64` | Longest password accepted. Below 64 is refused. |
| `passwords.check_breached` | `true` | Refuse a password found in Have I Been Pwned's range API; an outage lets it through. |
| `passwords.end_sessions_on_reset` | `true` | Sign every browser out after a password reset. |
| `passwords.normalize_unicode` | `false` | Hash and check every password authkit handles in Unicode NFKC form, moving older hashes over at sign-in. Needs the intl extension. See [Unicode normalisation](passwords.md#unicode-normalisation). |
| `passwords.require_change_when_breached` | `false` | Flag an account for a forced password change when a password that signs in is found in Have I Been Pwned. Needs `check_breached` and the published migration. See [Forcing a password change](passwords.md#forcing-a-password-change). |

## Fortify and factors

| Key | Default | Purpose |
| --- | --- | --- |
| `fortify.views` | `false` | Fortify view registration. The core supplies no Blade pages. |
| `fortify.features` | reset, profile, password, email verification, passkeys, account deletion | Exact feature names below. |
| `two_factor.enabled` | `false` | Exposes the TOTP enrollment/challenge API routes. Enrolled accounts still require a factor at login. |
| `two_factor.required` | `false` | Every account must hold a second factor (NIST AAL2): turns two-factor on, guards the account routes, lowers the password minimum to 8. See [requiring a second factor](two-factor-authentication.md#requiring-a-second-factor). |
| `two_factor.table` | `users` | Table targeted by the published TOTP migration. |
| `two_factor.challenge_expiration_minutes` | `5` | Login-challenge lifetime. |
| `two_factor.challenge_max_attempts` | `5` | Failed codes one challenge accepts before its token is invalidated. Counted per challenge, across addresses; failed second-factor proofs also count toward `lockout.max_attempts`. |

The default feature identifiers are `reset-passwords`, `update-profile-information`,
`update-passwords`, `email-verification`, `passkeys` and `delete-account`. Remove an identifier to disable its gated
routes, and remove application UI that calls them. `social-login` is the shared browser capability
identifier used by compatible social-login releases; check that package's installed version and
[configuration](https://github.com/laranail/authkit-social-login/blob/main/docs/configuration.md).

The core calls `Fortify::ignoreRoutes()` during registration, so a core-only install mounts none of
Fortify's browser routes at the application root -- including `POST /login`, `/logout` and
`/user/*`. Fortify's login pipeline does not check AuthKit's two-factor challenge or account lockout.
The browser surface belongs to `laranail/authkit-preset`, which mounts its own routes under its
configured prefix. An application mounting its own browser surface can explicitly register Fortify's
routes; AuthKit's password and account checks are bound into Fortify's sign-in and confirmation
actions for those routes, but Fortify's own login pipeline still does not enforce AuthKit's TOTP
challenge or durable account lockout. Use AuthKit's controllers or the preset where that pipeline is
required.

The verification mail needs a `verification.verify` route, so the core registers that GET route (and,
with `fortify.views` on, `verification.notice` and `password.reset`) when nothing else has the name.

## One-time codes

A code the application delivers and the user types back, not TOTP. See
[one-time codes](one-time-codes.md).

| Key | Default | Purpose |
| --- | --- | --- |
| `one_time_codes.length` | `6` | Characters per code. |
| `one_time_codes.validity_minutes` | `10` | How long an issued code stays acceptable. |
| `one_time_codes.characters` | `0123456789` | The alphabet codes are drawn from; multibyte is supported. |
| `one_time_codes.max_attempts` | `5` | Wrong guesses allowed against one code before it is deleted. |
| `one_time_codes.connection` | `null` | Connection holding the table; the default when null. |
| `one_time_codes.table` | `authkit_one_time_codes` | Set to `otps` to adopt a `laranail/otp` table in place. |

Unlike every other block in this file, these four values are **not cast**, so the service can
reject a malformed one rather than silently coercing it. The limit is per code: issuing a new code
starts a fresh count, so the application still owns how often a code may be requested.

## Two-factor methods, destinations and channels

| Key | Default | What it does |
|---|---|---|
| `two_factor.methods.totp` | `true` | Allows new TOTP enrolments |
| `two_factor.methods.email` | `false` | Allows new email-code enrolments |
| `two_factor.methods.sms` | `false` | Allows new SMS-code enrolments |
| `two_factor.destinations.email` | `email` | The account attribute holding the address |
| `two_factor.destinations.sms` | `phone` | The account attribute holding the number |
| `two_factor.channels.email` | `mail` | The registered channel used for email |
| `two_factor.channels.sms` | `sms` | The registered channel used for SMS — none ships |
| `two_factor.challenge_attempts_per_minute` | `10` | The challenge route's named limiter |

`methods.*` gates **enrolment only**. It is never read when deciding whether an account has a
factor, so switching one off cannot waive a factor already confirmed.

## One-time code limits

| Key | Default | What it does |
|---|---|---|
| `one_time_code.resend_cooldown_seconds` | `60` | Minimum gap between sends for one account and purpose |
| `one_time_code.resend_daily_max` | `10` | Sends per rolling 24 hours, per account and purpose |
| `one_time_code.verify_max_attempts` | `10` | Wrong codes per account before refusing, across resends |
| `one_time_code.verify_window_minutes` | `10` | How long that budget takes to clear |
| `one_time_code.sends_per_minute` | `5` | The code route's named limiter |

The verification budget lives outside the code row on purpose: issuing a code deletes the previous
row and resets its own attempt counter, so a resend would otherwise hand out a fresh budget of
guesses without limit. A cooldown of `0` still leaves a one-second floor.

## Tokens and API routes

| Key | Default | Purpose |
| --- | --- | --- |
| `tokens.driver` | `sanctum` | Registered issuer used for new tokens, and whether the token routes are registered. It does **not** decide whether Sanctum's `personal_access_tokens` table is created: that migration creates the table whenever it is absent, whatever the driver, so an application that moves to `sanctum` later is not left with no table and no migration to make one. |
| `tokens.abilities` | `user:read`, `user:update-profile`, `user:update-password` | Default token abilities. Fails closed: a missing key, an empty array or a non-array value issues tokens with no abilities; `*` is kept only when configured explicitly. |
| `tokens.expires_after_minutes` | `43200` | Token lifetime; `null` in PHP config delegates to the backend setting. |
| `api.enabled` | `true` | Register the core REST API. |
| `api.prefix` | `api/auth` | API URI prefix. |
| `api.name_prefix` | `laranail-auth-api.` | API route-name prefix. |
| `api.middleware` | `['api', 'throttle:60,1']` | Group middleware. Individual routes add further throttles. |
| `api.token_guards` | `['sanctum']` | Accepted token guards; enabled OAuth integration adds its Passport guard. |

Abilities do not replace application authorization. See [API routes](api-routes.md) and
[API tokens](api-tokens.md) for payloads, two-factor responses and issuance/revocation.

## Turnstile

`turnstile.enabled` defaults to `false`. `turnstile.site_key` and `secret_key` read
`TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY`. `turnstile.url` defaults to Cloudflare's siteverify
endpoint and `turnstile.input` to `cf-turnstile-response`. Core Turnstile rules apply to web
middleware routes. Preset CAPTCHA configuration belongs to the preset and `laranail/captcha`.

## Environment and cached configuration

The full mapping is in [Environment variables](environment.md). After editing configuration:

```bash
php artisan config:clear
php artisan route:list
```

Rebuild the application's configuration cache during deployment after verification.

---

[← Docs index](../README.md#documentation)
