# Environment variables

These names are read by this package's shipped configuration. Set deployment values in the host
application's environment; do not edit files under `vendor/`. Defaults and corresponding config
keys are explained in [Configuration](configuration.md).

| Variable |
| --- |
| `AUTHKIT_GUARD` |
| `AUTHKIT_USER_MODEL` |
| `AUTHKIT_RUN_MIGRATIONS` |
| `AUTHKIT_ROLLBACK_ALLOWED` |
| `AUTHKIT_BASE_MIGRATIONS_EXISTING` |
| `AUTHKIT_LOGIN_FIELD` |
| `AUTHKIT_LOGIN_REQUIRE_VERIFIED_EMAIL` |
| `AUTHKIT_LOGIN_VERIFICATION_RESEND_COOLDOWN_SECONDS` |
| `AUTHKIT_REGISTRATION_ENABLED` |
| `AUTHKIT_REGISTRATION_PROVIDERS` |
| `AUTHKIT_REGISTRATION_REQUIRE_NAME` |
| `AUTHKIT_REGISTRATION_CONFIRM_PASSWORD` |
| `AUTHKIT_ONBOARDING_PATH` |
| `AUTHKIT_ACCOUNTS_DISABLED_ATTRIBUTE` |
| `AUTHKIT_LINK_INTENT_TTL_MINUTES` |
| `AUTHKIT_SINGLE_USE_REQUIRE_LOCK` | `true` | Fail closed when the cache store cannot lock single-use two-factor challenges/codes and identity-link intents. |
| `AUTHKIT_LOCKOUT_ENABLED` |
| `AUTHKIT_LOCKOUT_MAX_ATTEMPTS` |
| `AUTHKIT_LOCKOUT_DURATION_MINUTES` |
| `AUTHKIT_SUSPICIOUS_LOGIN_ENABLED` |
| `AUTHKIT_SUSPICIOUS_LOGIN_NOTIFY` |
| `AUTHKIT_SUSPICIOUS_LOGIN_THRESHOLD` |
| `AUTHKIT_SUSPICIOUS_LOGIN_FAILURE_BURST` |
| `AUTHKIT_SUSPICIOUS_LOGIN_FAILURE_WINDOW` |
| `AUTHKIT_SUSPICIOUS_LOGIN_RETAIN_DAYS` |
| `AUTHKIT_SECURITY_NOTICES_ENABLED` |
| `AUTHKIT_RATE_LIMIT_MAX_ATTEMPTS` |
| `AUTHKIT_RATE_LIMIT_DECAY_MINUTES` |
| `AUTHKIT_PASSWORD_CONFIRMATION_TIMEOUT_SECONDS` |
| `AUTHKIT_PASSWORD_CONFIRMATION_RESTRICT_EMAIL_CODE` |
| `AUTHKIT_SESSIONS_IDLE_LOCK_MINUTES` |
| `AUTHKIT_SESSIONS_ABSOLUTE_LIFETIME_MINUTES` |
| `AUTHKIT_SESSIONS_MAX_PER_ACCOUNT` |
| `AUTHKIT_SETTINGS_STORE` |
| `AUTHKIT_TURNSTILE_ENABLED` |
| `TURNSTILE_SITE_KEY` |
| `TURNSTILE_SECRET_KEY` |
| `TURNSTILE_URL` |
| `AUTHKIT_PASSWORD_POLICY` |
| `AUTHKIT_PASSWORD_MIN_LENGTH` |
| `AUTHKIT_PASSWORD_MIN_LENGTH_WITH_SECOND_FACTOR` |
| `AUTHKIT_PASSWORD_MAX_LENGTH` |
| `AUTHKIT_PASSWORD_CHECK_BREACHED` |
| `AUTHKIT_PASSWORD_REPORT_BREACH_OUTAGE` |
| `AUTHKIT_PASSWORD_RESET_ENDS_SESSIONS` |
| `AUTHKIT_PASSWORD_NORMALIZE_UNICODE` |
| `AUTHKIT_PASSWORD_REQUIRE_CHANGE_WHEN_BREACHED` |
| `AUTHKIT_PASSWORD_HISTORY` |
| `AUTHKIT_PASSWORD_STRENGTH` |
| `AUTHKIT_TWO_FACTOR_ENABLED` |
| `AUTHKIT_TWO_FACTOR_REQUIRED` |
| `AUTHKIT_TWO_FACTOR_TABLE` |
| `AUTHKIT_TWO_FACTOR_CHALLENGE_EXPIRATION_MINUTES` |
| `AUTHKIT_TWO_FACTOR_CHALLENGE_MAX_ATTEMPTS` | `5` | Failed codes a single two-factor challenge accepts before its token is invalidated. |
| `AUTHKIT_ONE_TIME_CODES_LENGTH` |
| `AUTHKIT_ONE_TIME_CODES_VALIDITY_MINUTES` |
| `AUTHKIT_ONE_TIME_CODES_CHARACTERS` |
| `AUTHKIT_ONE_TIME_CODES_MAX_ATTEMPTS` |
| `AUTHKIT_TWO_FACTOR_DESTINATION_EMAIL` |
| `AUTHKIT_TWO_FACTOR_DESTINATION_SMS` |
| `AUTHKIT_TWO_FACTOR_CHANNEL_EMAIL` |
| `AUTHKIT_TWO_FACTOR_CHANNEL_SMS` |
| `AUTHKIT_SECURITY_QUESTIONS` |
| `AUTHKIT_USERNAMES_HISTORY` |
| `AUTHKIT_USERNAMES_RESERVE_DAYS` |
| `AUTHKIT_USERNAMES_CHANGE_EVERY_DAYS` |
| `AUTHKIT_ONE_TIME_CODE_RESEND_COOLDOWN_SECONDS` |
| `AUTHKIT_ONE_TIME_CODE_RESEND_DAILY_MAX` |
| `AUTHKIT_ONE_TIME_CODE_VERIFY_MAX_ATTEMPTS` |
| `AUTHKIT_ONE_TIME_CODE_SENDS_PER_MINUTE` | `5` | Code sends a minute per account, through the route's named limiter. |
| `AUTHKIT_PASSWORDLESS_ENABLED` | `false` | Registers the two sign-in-by-code endpoints. |
| `AUTHKIT_PASSWORDLESS_CHANNELS_EMAIL` | `true` | Allows `channel=email` at the start endpoint. |
| `AUTHKIT_PASSWORDLESS_CHANNELS_SMS` | `false` | Allows `channel=sms`; a channel must also be registered. |
| `AUTHKIT_PASSWORDLESS_QUEUE_DELIVERY` | `true` | Sends the sign-in code from the queue, as an encrypted job; needs a queue worker. |
| `AUTHKIT_PASSWORDLESS_CHALLENGE_EXPIRATION_MINUTES` | `10` | Lifetime of a sign-in-by-code challenge token. |
| `AUTHKIT_PASSWORDLESS_ATTEMPTS_PER_MINUTE` | `5` | The sign-in-by-code routes' named limiter, per address. |
| `AUTHKIT_TWO_FACTOR_CHALLENGE_ATTEMPTS_PER_MINUTE` | `10` | Challenge submissions a minute per address, through the route's named limiter. |
| `AUTHKIT_TWO_FACTOR_METHODS_TOTP` | `true` | Allows new authenticator-app enrolments. |
| `AUTHKIT_TWO_FACTOR_METHODS_EMAIL` | `false` | Allows new email-code enrolments. |
| `AUTHKIT_TWO_FACTOR_METHODS_SMS` | `false` | Allows new SMS-code enrolments; a channel must also be registered. |
| `AUTHKIT_ONE_TIME_CODE_VERIFY_WINDOW_MINUTES` |
| `AUTHKIT_TOKEN_DRIVER` |
| `AUTHKIT_TOKEN_EXPIRES_AFTER_MINUTES` |
| `AUTHKIT_API_ENABLED` |
| `AUTHKIT_API_PREFIX` |
| `AUTHKIT_API_ROUTE_NAME_PREFIX` |

## Apply changes

```bash
php artisan config:clear
php artisan route:list
```

Check the configured route prefix and guard, then rebuild the configuration cache as part of your
deployment. Never commit filled provider-secret or signing-key variables. A variable mentioned by
a different package does not configure this package unless explicitly mapped here.

---

[← Docs index](../README.md#documentation)
