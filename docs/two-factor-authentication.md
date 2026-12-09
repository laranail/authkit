# Two-factor authentication

Auth Kit supports TOTP through standard `otpauth` enrollment URIs. Authenticator apps such as 1Password and Google Authenticator can scan the setup QR code or accept the displayed secret manually.

This is the time-based code an authenticator app derives from a shared secret — nothing is sent
to the user. For a code the server issues and the application delivers, see
[one-time codes](one-time-codes.md).

## Enable

Publish the migration and run it:

```sh
php artisan vendor:publish --tag=laranail::authkit-two-factor-migrations
php artisan migrate
```

For an API-only Auth Kit installation, set `laranail.authkit.two_factor.enabled` to `true` in the published Auth Kit config. The preset enables this core setting when `Features::twoFactorAuthentication()` is present in the preset feature list. The installer accepts `--two-factor-authentication`.

The migration adds `two_factor_method` (`none` or `totp`, default `none`), the encrypted TOTP secret and recovery-code columns, and a confirmation timestamp. Configure `laranail.authkit.two_factor.table` if the authentication model uses a table other than `users` before running the migration.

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

When the account has confirmed TOTP enrollment, `POST /api/auth/login` returns HTTP 202 with `status: mfa_required`, a short-lived `challenge_token`, and `expires_in`. Submit that token with the user's TOTP or recovery code to `POST /api/auth/two-factor/challenge`; only a successful challenge returns a bearer token from the configured issuer (Sanctum by default). Failed attempts are throttled, and challenges expire after five minutes by default.

Authenticated clients can inspect `GET /api/auth/user/two-factor`, start enrollment with `POST /api/auth/user/two-factor` (send the current `password`), confirm with `POST /api/auth/user/two-factor/confirm`, disable with `POST /api/auth/user/two-factor/disable`, and replace recovery codes with `POST /api/auth/user/two-factor/recovery-codes`. Enrollment confirmation returns the recovery codes once; disable and recovery-code replacement require a current TOTP or unused recovery code.

API tokens issued after the challenge carry the `two-factor:verified` ability or scope. The
`laranail-authkit-two-factor` middleware checks this exact ability or scope (not wildcard matching)
and confirms that TOTP remains enabled. Accounts with method `none` retain the existing
password-only login response.

TOTP verification delegates to Fortify's provider, which applies its configured verification window and replay cache. Keep the application encryption key secure and stable because it protects stored TOTP and recovery secrets.

---

[← Docs index](../README.md#documentation)
