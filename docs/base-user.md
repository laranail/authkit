# Base user and base migrations

authkit ships the account every flow expects, so an application extends it instead of copying
Laravel's skeleton and adding to it.

```php
namespace App\Models;

use Simtabi\Laranail\AuthKit\Models\User as AuthKitUser;

class User extends AuthKitUser
{
    // Your columns, relations and traits.
}
```

`Models\User` carries Sanctum tokens, passkeys, notifications and a hashed password, and hides
`two_factor_secret` and `two_factor_recovery_codes` from `toArray()` and JSON. `App\Models\User::factory()`
builds an `App\Models\User`, so the factory follows the subclass.

## What the base users table holds

`users` is Laravel's own table plus the three two-factor columns Fortify defines, declared exactly
as Fortify declares them and in its order, and authkit's own `two_factor_method` after them:

| Column | Type | Who defines it |
|---|---|---|
| `name`, `email`, `email_verified_at`, `password`, `remember_token`, timestamps | Laravel's own | the skeleton |
| `two_factor_secret` | nullable `text` | Fortify |
| `two_factor_recovery_codes` | nullable `text` | Fortify |
| `two_factor_confirmed_at` | nullable `timestamp` | Fortify |
| `two_factor_method` | `string(20)`, default `none` | authkit |

They are here because an authkit application needs them anyway: `two_factor_secret` is what the
two-factor service reads on every sign-in, and without these three the base table cannot hold a
second factor at all.

`two_factor_method` is authkit's own column, and it is a string rather than an enum, so a method added
later never needs an `ALTER` of your `users` table (on PostgreSQL an enum column cannot be changed
that way at all). It is here because the two-factor service reads it on every sign-in, as it reads
`two_factor_secret`. The two-factor migration still adds the column wherever it is absent, which is
every application whose `users` table this file did not create; on the base table it finds all four
columns present and changes nothing, so enrolling a factor no longer needs
`laranail::authkit-two-factor-migrations` to be published first.

> **Do not also run Fortify's published two-factor migration.** Fortify publishes
> `2014_10_12_200000_add_two_factor_columns_to_users_table` rather than loading it, and that file adds
> the three columns with no existence check. On a database where both run, it fails with
> `duplicate column name: two_factor_secret` and the whole `migrate` run stops. Delete the published
> file, or never publish it — the columns are identical either way.
> `php artisan laranail::authkit.install-base` names the file if your application has it, and leaves
> it alone: removing another package's published migration is your decision, not the command's.
> An application whose `users` table already exists is unaffected, because authkit's copy creates
> nothing there.

## Install the base migrations

```bash
php artisan laranail::authkit.install-base --dry-run   # list what would be replaced, change nothing
php artisan laranail::authkit.install-base             # ask, then replace and publish
```

It publishes three files under the skeleton's own names: `0001_01_01_000000_create_users_table`
(users, password reset tokens, sessions), `…_000001_create_cache_table` and `…_000002_create_jobs_table`.
They are not run by a plain `php artisan migrate`; the command, or
`vendor:publish --tag=laranail::authkit-base-migrations`, puts them in your application.

**What it replaces, and what that does not mean.** Before publishing, the command lists every
migration in `database/migrations` that creates only these tables (`users`, `password_reset_tokens`,
`sessions`, `cache`, `cache_locks`, `jobs`, `job_batches`, `failed_jobs`), whatever it is called, and
asks before moving them to `database/migrations/_replaced-by-authkit` (or deleting or keeping them, see
[below](#what-happens-to-your-existing-files)). With the default, replaced means moved:

- Nothing is deleted, and the migrator does not read the new folder.
- No table or row is touched. authkit's copies create a table only when it is missing, so a database
  that already has `users` keeps it as it is.
- A file that also creates another table, or only alters `users`, is kept and not listed as replaced.
  If one of those has the same name as a base file, the command says so, and publishing skips
  authkit's copy of that name until you merge them.
- `php artisan migrate:rollback` of a batch that recorded a moved file reports that migration as
  missing. Put the file back from `_replaced-by-authkit` first if you need that rollback.

`--force` skips the question; without a terminal and without `--force` it changes nothing.

## What happens to your existing files

Set by `laranail.authkit.base_migrations.existing` (`AUTHKIT_BASE_MIGRATIONS_EXISTING`), or for one run
by `--existing=`:

| Value | The files it found | Asks first |
| --- | --- | --- |
| `move` (default) | Moved to `database/migrations/_replaced-by-authkit` | Yes |
| `delete` | Deleted. Only your version control has them afterwards | Yes |
| `keep` | Left in place; authkit's copy of the same name is then skipped by publishing | No |

Every value lists the files first, and none of them touches a table or a row. The default is `move`
because a deleted file cannot be put back by the command; choose `delete` once you have the files in
version control and no longer want the copies.

## Why the same file names

The migrator records migrations by name. Publishing under the skeleton's names makes the package's
file take the place of the skeleton's: an application that already ran the skeleton's migration sees
authkit's as done, and a new application runs authkit's once instead of two files that create the same
table.

The columns authkit's own features add to `users` (two-factor, a forced password change) still come
from their own migrations, on top of this table.

---

[← Docs index](../README.md#documentation)
