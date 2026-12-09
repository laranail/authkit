# Testing

From the package directory, run:

```bash
XDEBUG_MODE=off vendor/bin/pest --colors=never --no-coverage
composer pint
```

The feature suite covers credentials, registration, logout, resets, profile and password updates, passkeys, tokens, and Turnstile behavior. Social identity handling and provider callbacks are tested by [`laranail/authkit-social-login`](https://github.com/laranail/authkit-social-login). In the consuming application, test application-owned routes, response overrides, middleware, mail delivery, and the configured guard.

## CI and local databases

Local tests use SQLite. GitHub Actions also checks MySQL, MariaDB and PostgreSQL on PHP 8.5,
alongside PHP/dependency combinations. Coverage is disabled and server-database suites run
sequentially. No local database server installation is required. `composer test` currently enables
parallel mode; use the explicit command above to reproduce the CI invocation.

## An expected-to-fail statement runs in a savepoint

On PostgreSQL a failed statement aborts the **whole** transaction, so every query after it answers
`SQLSTATE[25P02]: current transaction is aborted` -- including the assertions that were the point of
the test. MySQL and SQLite tolerate it, so a plain `expect(...)->toThrow(QueryException::class)`
followed by more queries passes on three of the four matrix drivers and fails only on the fourth.

A nested `DB::transaction()` is a `SAVEPOINT`, and rolling back to it clears the error state:

```php
function statementFails(callable $statement): bool
{
    try {
        DB::transaction($statement);

        return false;
    } catch (Illuminate\Database\QueryException) {
        return true;
    }
}
```

`tests/Feature/TwoFactorMigrationTest.php` is the worked example. Both of its constraint assertions
were written the plain way, passed locally, and failed in CI on the PostgreSQL leg alone.

## The rate limiter lives in the cache, which the database refresh does not reset

A test that exercises a limit must flush the cache itself. `LazilyRefreshDatabase` rolls the
database back between cases and leaves the cache alone, so a second case inherits the first's spent
budgets — and because Laravel's route throttle keys a guest on `domain|ip` with no route in it,
every guest route in a group shares one counter. The symptom is a `429` with the message
`Too Many Attempts.` arriving far earlier than the limit under test, from a mechanism the test was
not written about.

```php
beforeEach(function (): void {
    cache()->flush();
});
```

Two more things worth knowing before writing one:

- **`travel()` does expire array-store cache entries.** `ArrayStore` compares against
  `Carbon::now()`, so time travel works on rate-limiter keys.
- **A cooldown configured as `0` still has a one-second floor** (`max(1, …)`), so a loop of sends
  must travel past it rather than assume no cooldown.

## Package guard coverage

The normal sequential command collects `tests/Architecture` as well as feature tests:

- `AssertsNoFacadeCalls` scans all package classes with a file-count floor. Providers are the
  composition root. Retained static/framework bridges have a reason beside the exact call;
  there is no whole-file allowlist. New hidden service dependencies fail the scan.
- `AssertsDriverContract` rejects bare package config reads in source and routes. Driver tests
  resolve the actual configured guards, issuers, providers or frontend stacks; these checks do
  not replace a manager with a mock.
- Published-config tests use application files and the package's actual load path, not a config
  value planted by the harness. Core, preset and OAuth use Laravel's config bootstrap; social
  exercises the package-tools published override bridge.
- `AssertsNoStateLeak` runs two distinct request identities/mounts in one container, retaining
  singletons and statics while flushing scoped instances. The first marker must be observed and
  cannot leak into the second request.
- The credential guard still scans the full test tree, with runtime-generated secrets.

For a focused run:

```bash
XDEBUG_MODE=off vendor/bin/pest --colors=never --no-coverage tests/Architecture tests/Feature/DriverContractTest.php tests/Feature/RequestStateIsolationTest.php tests/Feature/PublishedConfigOverrideTest.php
```

Resolve actions, controllers and rules through Laravel's container so their constructor contracts
are supplied. Manual construction and subclasses with their own constructors must supply or
forward those dependencies. Public execution methods and static compatibility APIs keep their
existing signatures.

---

[← Docs index](../README.md#documentation)
