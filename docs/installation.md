# Installation

Install the headless core to use its REST API and authentication actions. Add the Blade preset only
when you want its browser UI.

## Requirements

- PHP `^8.5`, Laravel `^13.0`. CI gates on PHP 8.5 and runs PHP 8.6 as an informational leg until Laravel lists it.
- Fortify `^1.38` and Sanctum `^4.0`, installed through Composer.
- An Eloquent authenticatable model and its users table, owned by the application.
- One of four databases: SQLite, MySQL 8.4, MariaDB 11.4 or PostgreSQL 17. These are the four CI
  runs the package's own migrations up and down against on every change; a migration refuses any
  other driver by name rather than guessing at its SQL.

## Point Composer at the repositories

Add these entries to the application's `composer.json`, merging with existing entries. Composer
ignores a dependency's repositories. AuthKit needs only `laranail/package-tools` from the Laranail
family; console, captcha and database tools are not core requirements.

```json
"repositories": [
    {"type": "vcs", "url": "https://github.com/laranail/authkit.git"},
    {"type": "vcs", "url": "https://github.com/laranail/package-tools.git"},
    {"type": "composer", "url": "https://repo.packagist.org", "exclude": ["laranail/*"]},
    {"packagist.org": false}
]
```

```bash
composer require laranail/authkit
php artisan vendor:publish --tag=laranail::authkit-config
```

Laravel discovers `AuthKitServiceProvider` automatically. The config is published to
`config/laranail/authkit.php` and read under `laranail.authkit`.

## Prepare API tokens

With the default Sanctum issuer, add `Laravel\Sanctum\HasApiTokens` to the authenticatable model.
Publish Sanctum's migration if the application does not already have `personal_access_tokens`:

```bash
php artisan vendor:publish --tag=sanctum-migrations
php artisan migrate
```

Do not add a second migration for an existing token table. The preset installer performs this setup
when run with `--api`; core-only applications own it. See [API tokens](api-tokens.md).

## Install the account lockout table

[Account lockout](account-lockout.md) is on by default, so its table is required. Until it exists,
sign-in fails closed with an error that names this tag:

```bash
php artisan vendor:publish --tag=laranail::authkit-lockout-migrations
php artisan migrate
```

To install without it for now, set `AUTHKIT_LOCKOUT_ENABLED=false`. Nothing then bounds password
guessing from rotating addresses.

## Optional authentication features

Publish only the migrations for the features you enable:

```bash
php artisan vendor:publish --tag=laranail::authkit-passkey-migrations
php artisan vendor:publish --tag=laranail::authkit-two-factor-migrations
php artisan vendor:publish --tag=laranail::authkit-suspicious-login-migrations
php artisan vendor:publish --tag=laranail::authkit-one-time-code-migrations
php artisan migrate
```

> **Upgrading an existing install:** the two-factor migration set gained a second file that
> relaxes `two_factor_method` from a two-value enum to a plain string, so a method added later can
> be stored without altering the column again. On MySQL and MariaDB that crosses type families and
> runs as `ALGORITHM=COPY` — a full table copy of the application's users table under a metadata
> lock. Run it in a maintenance window, or through `gh-ost` or `pt-online-schema-change`.
> PostgreSQL only drops a check constraint, which is instant; SQLite rebuilds the table. A fresh
> install is unaffected: the create migration already ships a string, so the second file is a
> no-op. See [UPGRADING.md](../UPGRADING.md).

Configure the model and browser client in [Passkeys](passkeys.md), or enable and configure
[Two-factor authentication](two-factor-authentication.md) or
[suspicious login detection](suspicious-login.md). The one-time-code table backs any feature
that sends a code to a user, and nothing issues one until a feature asks for it — see
[one-time codes](one-time-codes.md). Publishing a migration alone does not configure any of them:
each is off until its own `enabled` key is set, and suspicious login, which writes on the login
path, must have its table in place first. Password
reset and verification also need working mail delivery.

## Verify

```bash
php artisan config:clear
php artisan route:list --path=api/auth
```

The API is enabled by default. Its prefix and middleware are configurable; use the configured
prefix in `route:list`. Follow [Getting started](getting-started.md) to register, sign in and use a
bearer token. For browser pages install [authkit-preset](https://github.com/laranail/authkit-preset);
for provider login install [authkit-social-login](https://github.com/laranail/authkit-social-login).

## Running alongside Fortify's own migration

Three of the four two-factor columns -- `two_factor_secret`, `two_factor_recovery_codes` and
`two_factor_confirmed_at` -- are also added by Fortify's
`2014_10_12_200000_add_two_factor_columns_to_users_table`, which ships enabled in any application
using `laravel/fortify`. This package's migration adds each column **only when it is absent**, so
publishing both is safe in either order and running either twice is a no-op.

`two_factor_method` is the only one of the four this package owns, and it is the only one a rollback
of this migration drops where Fortify's migration has run -- Fortify's own `down()` owns the other
three, and the enrolled secrets in them. Where Fortify's migration has **not** run, this migration
created all four and its rollback takes all four.

---

[← Docs index](../README.md#documentation)
