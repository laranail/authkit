# Installation

Install the headless core to use its REST API and authentication actions. Add the Blade preset only
when you want its browser UI.

## Requirements

- PHP `^8.5`, Laravel `^13.0`. CI gates on PHP 8.5 and runs PHP 8.6 as an informational leg until Laravel lists it.
- Fortify `^1.43`, `laravel/passkeys` `^0.3` and Sanctum `^4.0`, installed through Composer.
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
php artisan migrate
```

Laravel discovers `AuthKitServiceProvider` automatically, and `php artisan migrate` creates every
table the package uses; nothing has to be published first. The shipped settings are read under
`laranail.authkit` and can be overridden from the environment. To change one that has no
variable, publish the config to `config/laranail/authkit.php`:

```bash
php artisan vendor:publish --tag=laranail::authkit-config
```

## Prepare API tokens

With the default Sanctum issuer, add `Laravel\Sanctum\HasApiTokens` to the authenticatable model.
Sanctum's guard refuses a token whose owner lacks it. `php artisan migrate` creates Sanctum's
`personal_access_tokens` table when the application has none; an application that already ran
`php artisan install:api` or published `sanctum-migrations` keeps its own table, and the package's
copy does nothing.

The table is created whatever `tokens.driver` is set to. Until 0.4 the migration returned early for
any driver but `sanctum`, which meant the driver configured on the day you happened to migrate
decided whether the table would ever exist: an application that migrated under `passport` and later
moved to `sanctum` had no table and no migration left to create one. The cost of creating it anyway
is one empty table in an application that never issues a Sanctum token. See
[API tokens](api-tokens.md).

## The tables `php artisan migrate` creates

| Table or columns | Used by |
| --- | --- |
| `authkit_account_lockouts` | [Account lockout](account-lockout.md), on by default |
| `authkit_one_time_codes` | [One-time codes](one-time-codes.md): emailed or texted second factors and passwordless sign-in |
| `passkeys` | [Passkeys](passkeys.md) |
| `authkit_login_attempts` | [Suspicious login detection](suspicious-login.md) |
| `authkit_session_states` | [Session lock, lifetime and limits](sessions.md), off until configured |
| `two_factor_*` columns on `users` | [Two-factor authentication](two-factor-authentication.md) |
| `personal_access_tokens` | Sanctum tokens, only when the application has none, whatever `tokens.driver` says |

Each table is created whether or not its feature is on, so turning a feature on later needs no
migration. The table and connection names are configurable under each feature's key; set them
before migrating. The two-factor columns go on `laranail.authkit.two_factor.table`, `users` by
default, which must exist when the migration runs.

## The migration `php artisan migrate` does not run

Two migrations are publish-only: the package never hands them to the migrator, so installing or
upgrading authkit does not alter the users table for either.

| Table or columns | Used by | Tag |
| --- | --- | --- |
| `password_change_required_at` on the user model's table. **Deprecated**: laranail/password-history's `password_states` row keeps it, with no change to this table | [Forcing a password change](passwords.md#forcing-a-password-change) | `laranail::authkit-password-change-migrations` |
| `password_set_at` on the user model's table. **Deprecated**, for the same reason | [Whether a password was chosen](passwords.md#whether-a-password-was-chosen) | `laranail::authkit-password-change-migrations` |
| `username_set_at` on the user model's table | [The username cooldown](usernames.md#the-cooldown) | `laranail::authkit-username-migrations` |

The first two rows exist only for an application that cannot install laranail/password-history.
Prefer that package: `composer require laranail/password-history` and `php artisan migrate` give
both facts without touching the users table.

```bash
php artisan vendor:publish --tag=laranail::authkit-password-change-migrations
php artisan vendor:publish --tag=laranail::authkit-username-migrations
php artisan migrate
```

Without it, no account is treated as flagged, and the command that flags one explains how to add it.

## Extend authkit's user, and replace the skeleton's migrations

`Models\User` is the account an application extends, and the users, cache and jobs migrations are
published under the skeleton's own file names so that they replace its files. The command lists what
it replaces and asks first; nothing is deleted and no table is touched. See
[Base user and base migrations](base-user.md).

```bash
php artisan laranail::authkit.install-base --dry-run
php artisan laranail::authkit.install-base
```

The tag is `laranail::authkit-base-migrations`. It is publish-only, like the password-change one.

The base `users` table carries Fortify's three two-factor columns, so **do not also run Fortify's
published `add_two_factor_columns_to_users_table`**: it adds them with no existence check and fails
the whole `migrate` run on a duplicate column. The install command names that file if you have it.
[Base user and base migrations](base-user.md) has the table and the reasoning.

## Run your own copies instead

Set `AUTHKIT_RUN_MIGRATIONS=false` and the package hands the migrator nothing. Publish the
migrations you want, edit them if needed, and migrate:

```bash
php artisan vendor:publish --tag=laranail::authkit-table-migrations
php artisan vendor:publish --tag=laranail::authkit-two-factor-migrations
php artisan vendor:publish --tag=laranail::authkit-two-factor-upgrade-migrations
php artisan migrate
```

`laranail::authkit-two-factor-upgrade-migrations` is needed only by an application upgrading from
before 0.2.0, where `two_factor_method` was created as `enum('none','totp')` and refuses any method
added since. It finds nothing to change on a fresh install.

> **On MySQL and MariaDB that repair copies the whole `users` table.** Relaxing an enum crosses type
> families, so it runs as `ALGORITHM=COPY`, under a metadata lock. Run it in a maintenance window, or
> through `gh-ost` or `pt-online-schema-change`. PostgreSQL only drops a constraint, which is
> catalog-only and instant; SQLite rebuilds the table, which Laravel does for any `change()` there.

`laranail::authkit-table-migrations` publishes one file that creates the five tables authkit keeps for
itself: account lockouts, one-time codes, passkeys, session states and login attempts. Releases up to
0.3.0 had a file and a tag for each. The five tags (`laranail::authkit-lockout-migrations`,
`laranail::authkit-passkey-migrations`, `laranail::authkit-suspicious-login-migrations`,
`laranail::authkit-one-time-code-migrations` and `laranail::authkit-session-migrations`) are deprecated
and each still publishes that same file, so a script written against one keeps working. Because every table is created
only when missing, an application that already ran the earlier files runs the new one as a no-op.

Account lockout is on by default and fails sign-in closed until its table exists; the account routes fail closed the same way until the session-state table exists. Sanctum's table
then comes from `php artisan install:api` or `vendor:publish --tag=sanctum-migrations`.

A published copy keeps the shipped file name, and the migrator records migrations by name, so
publishing with `AUTHKIT_RUN_MIGRATIONS` left on never runs a migration twice: the application's
copy is the one that runs.

> **Upgrading an existing install:** the two-factor migration relaxes `two_factor_method` from a two-value enum to a plain string, so a method added later can
> be stored without altering the column again. On MySQL and MariaDB that crosses type families and
> runs as `ALGORITHM=COPY` — a full table copy of the application's users table under a metadata
> lock. Run it in a maintenance window, or through `gh-ost` or `pt-online-schema-change`.
> PostgreSQL only drops a check constraint, which is instant; SQLite rebuilds the table. A fresh
> install is unaffected: it creates a string, so there is no enum to relax. See [Upgrading](upgrading.md).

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
php artisan laranail::authkit.doctor
php artisan route:list --path=api/auth
```

`laranail::authkit.doctor` checks what the enabled features need and changes nothing: the
application key, the user model and whether it can hold Sanctum tokens and passkeys, every table
and two-factor column an enabled feature uses, on its configured connection. It fails, and exits
`1`, on anything a feature cannot work without. It warns about settings that work but do less than
expected: a session driver that keeps no sessions to list, a `log` or `array` mailer that delivers
no codes or links, and an `array` cache, which forgets two-factor challenges, passkey ceremonies
and password confirmations between requests. A feature that is switched off is not checked. Run it
in a deploy step to stop a release that would answer `500` on its first sign-in.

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
