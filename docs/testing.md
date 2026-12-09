# Testing

From the package directory, run:

```bash
XDEBUG_MODE=off vendor/bin/pest --colors=never --no-coverage
composer pint
```

The feature suite covers credentials, registration, logout, resets, profile and password updates, passkeys, tokens, and Turnstile behavior. Social identity handling and provider callbacks are tested by [`laranail/authkit-social-login`](https://github.com/laranail/authkit-social-login). In the consuming application, test application-owned routes, response overrides, middleware, mail delivery, and the configured guard.

## The breach check in your own suite

New passwords are checked against Have I Been Pwned's range API by default, so an application's
tests that register users or change passwords reach the network. The check fails open, so a suite
without network access still passes, silently, which is why a fake is worth adding. Answer the range
API in the base test case, finding nothing:

```php
Http::fake(['api.pwnedpasswords.com/range/*' => Http::response('', 200)]);
```

Or turn the check off for tests only, in `phpunit.xml`:

```xml
<env name="AUTHKIT_PASSWORD_CHECK_BREACHED" value="false"/>
```

To test that a breached password is refused, answer with the suffix of the password's SHA-1 and a
count, as this package's own `PasswordPolicyTest` does.

## Account lockout in your own suite

Account lockout is on by default and reads its table on every sign-in, so an application's tests
that sign users in need that table. A suite that runs `migrate`, `RefreshDatabase` or
`LazilyRefreshDatabase` has it, because the package hands the migrator its own migrations. A
suite with `AUTHKIT_RUN_MIGRATIONS=false` loads the package's copy by path:

```php
protected function defineDatabaseMigrations(): void
{
    $this->loadMigrationsFrom(base_path('vendor/laranail/authkit/database/migrations/lockout'));
}
```

Without the table, every sign-in fails with the missing-table error, as it would in production. The
migration reads `laranail.authkit.lockout.table`, so set a custom table name before the database
migrates; a suite that migrates lazily on first use creates the table under whatever name the
config holds at that moment.

## CI and local databases

Local tests use SQLite by default and need no database server. GitHub Actions also checks
MySQL 8.4, MariaDB 11.4 and PostgreSQL 17 on PHP 8.5, alongside the PHP and dependency combinations.
Coverage is disabled and server-database suites run sequentially. `composer test` enables parallel
mode; use the explicit command above to reproduce the CI invocation.

To run the server legs locally, start the disposable databases in `compose.yml`, which names the
same images as CI's matrix (`TestDatabaseMatrixTest` keeps the two in step). Starting them again
while they run changes nothing:

```bash
docker compose up -d --wait
```

Then point the suite at one of them, as CI does:

```bash
DB_CONNECTION=mysql DB_HOST=127.0.0.1 DB_PORT=33306 DB_DATABASE=authkit_test DB_USERNAME=authkit DB_PASSWORD=secret vendor/bin/pest --no-coverage
DB_CONNECTION=mariadb DB_HOST=127.0.0.1 DB_PORT=33307 DB_DATABASE=authkit_test DB_USERNAME=authkit DB_PASSWORD=secret vendor/bin/pest --no-coverage
DB_CONNECTION=pgsql DB_HOST=127.0.0.1 DB_PORT=55432 DB_DATABASE=authkit_test DB_USERNAME=authkit DB_PASSWORD=secret vendor/bin/pest --no-coverage
```

The three legs use separate servers, so they can run at once. Their data lives in memory and is
gone on restart; `docker compose down -v` removes them. The ports are not the defaults, so a
database installed on the host keeps its own.

## Static analysis

Larastan at **level 8** over `src/` and `database/`:

```bash
composer analyse
```

`phpstan-baseline.neon` holds **56 entries covering 63 errors**, down from 83 and 100 when Larastan
was first added. The level was measured rather than chosen -- no level is clean (5 reports 26, 6
reports 53, 7 reports 66) -- so lowering it would have hidden whole categories instead of the
specific lines in the baseline.

### The largest cluster was not a typing question

27 of those entries read `expects Authenticatable, Authenticatable|null given`. That looks like the
Eloquent-model gap and is not: it is **nullability**. `$request->user()` is typed `?Authenticatable`,
and every route reaching these controllers sits behind authentication middleware -- so the invariant
held, and nothing in the code said so. The same was true of `AuthResult::$user`, nullable because
three of its four named constructors carry no user.

Both are now stated once and enforced:

| | |
|---|---|
| `Http\Controllers\Concerns\ResolvesAuthenticatedUser` | `authenticatedUser()` and `authenticatedUserModel()`. A route registered without the middleware fails with a message naming the route, rather than as a TypeError inside a service. It is a 500, not a 401: answering 401 would present a packaging bug as a credentials problem. |
| `Support\AuthResult::authenticated()` | Total on a passed result, refuses on any other. `$user` stays public and unchanged beside it. |

Resolving once also removed repeated work: `TwoFactorManagementController::show()` went back through
the guard **five times** for one response.

Three copies of the same `two_factor_method` unwrapping collapsed into
`TwoFactorAuthentication::methodFor()` -- one inline in a JSON payload, one private in
`LoginController`, one in `CompletePasswordlessLogin` -- each reading a property `Authenticatable`
does not declare, outside the class that owns the column.

**The baseline ratchets: it may shrink, never grow.** CI asserts the entry count against the number
recorded when it was taken, so regenerating it to make the job green fails instead. A new error is
fixed, not baselined.

Adding Larastan found five real defects, and they were fixed rather than baselined:

| Finding | Why it mattered |
|---|---|
| `catch (Illuminate\Cache\LockTimeoutException)` | That class does not exist -- the real one is under `Contracts`. A catch on a missing class never matches, so both lock-timeout degradations were dead code and the challenge endpoints answered 500 under contention. |
| `encryptString()` / `decryptString()` on the `Encrypter` contract | Those are `StringEncrypter`'s. Laravel's encrypter implements both, so it worked; any other binding failed at the first enrolment. |
| `deleteToken()` on the `PasswordBroker` contract | On the concrete broker only. A custom broker would have been a PHP error mid-deletion, after rows had gone. |
| `validateWithBag()` on the `Validator` contract | On the concrete validator only. |
| `generateSecretKey(32)` | Fortify's contract declares no parameters, so the configured secret length depends on the concrete provider. Baselined with that reason rather than silently dropped. |

Four of the five are the same shape: this package types against Laravel's contracts, which is
correct, and called methods only the concrete classes declare.

## Why the baseline is 14 entries and not 56

The baseline opened at 83 entries covering 100 errors. Closing two groups took it to 14, and what
each group turned out to be is worth more than the number.

**Twenty-seven were undeclared array shapes**, which sounds mechanical and mostly was -- `via()`
returns `array<int, string>`, a `rules()` method returns `array<string, array<int, string>>`. Two
were not. `Illuminate\Contracts\Auth\Authenticatable` written into a docblock **without an import**
resolves against the current namespace, so three Fortify action files silently named
`…\AuthKit\Actions\Authenticatable`, a class that does not exist. PHPStan reported it sixteen
times -- and the damage is not the sixteen reports. An unknown parameter type makes the analyser
stop reasoning about that variable, so every real finding about `$user` in those three files was
being **suppressed** by the annotation meant to describe it. Writing the annotation and believing
it would have been worse than leaving the shape undeclared.

The repair also corrected the type: those bodies call `forceFill()`, `getTable()` and `getKey()`
beside `getAuthIdentifier()`, so the honest type is the intersection `Authenticatable&Model`, which
is what they now declare. Fortify's own contracts leave the parameter untyped, so a native type
would break the signature -- the docblock is the only place it can be stated.

**Twenty-one were labelled "cache reads typed mixed", and not one of them was a cache read.** They
were four unrelated things: nine container-as-array reads (`$app['config']` on a contract that
declares no `ArrayAccess`), eight more nullability sites, three reads off a `?stdClass` query row,
and one offset on `mixed`. Two of those are worth stating plainly:

- **Eight were the nullability seam that had been reported as closed.** The three `final` API
  controllers were wired to the invariant; the three abstract email-verification controllers were
  not. The trait now sits on `AbstractAuthController`, so all of them inherit it, and
  `PasswordlessOutcome` gained `signedInToken()` for the same reason `AuthResult` gained
  `authenticated()`.
- **Three were a lockout counter that failed open.** `AccountLockout::change()` reads the row with
  `insertOrIgnore` then `first()`. Reading on through a null row is not harmless: PHP warns and
  evaluates every attribute to null, which reads as *fresh account, no failures* -- a free attempt,
  and a lockout that has silently stopped counting. It now refuses instead of granting.

One finding was reported and deliberately not changed: `Api\LoginController::$cache` is injected,
assigned and never read. Removing an injected dependency changes a constructor signature, so it
waits for a decision rather than being tidied away.

## The baseline cannot absorb a defect

`--generate-baseline` records whatever is true when it runs. That is the point of it, and it is also
the hazard: a defect introduced minutes earlier is written in beside the legitimate entries and
becomes indistinguishable from them.

This is not hypothetical. A file-wide rewrite once left `$user` undefined inside
`LoginController::passed()`. PHP 8 treats that as a warning evaluating to `null`, so the method
silently passed null -- the exact defect the change existed to remove -- the whole suite stayed
green, and the regeneration wrote the finding into the baseline, where it would have been carried
forward indefinitely.

So the baseline is not a free-form exemption list. `tests/Architecture/BaselineAdmissibilityTest.php`
refuses twelve identifiers outright:

```
variable.undefined        variable.uninitialized   class.notFound         function.notFound
method.notFound           staticMethod.notFound    constant.notFound      classConstant.notFound
deadCode.unreachable      instanceof.alwaysFalse   booleanNot.alwaysTrue  booleanNot.alwaysFalse
```

Each means *this code cannot work as written*, as against *this type is imprecise*, which is what a
baseline is for. `property.notFound` is deliberately **not** on the list: its one entry is
`OneTimeCode::$token`, an Eloquent attribute Larastan cannot see on the model.

The guard asserts the file exists, is non-empty and holds more than twenty entries before it checks
anything, so a moved or emptied baseline fails rather than passing vacuously. It was proven red three
ways: with the real `variable.undefined` entry that was absorbed, with the `class.notFound` from the
dead `LockTimeoutException` catch, and with an emptied file.

**Read a regenerated baseline before trusting it.** The guard catches the twelve worst identifiers;
it cannot tell you that an `argument.type` entry appeared because the code got worse.

## An expected-to-fail statement runs in a savepoint

On PostgreSQL a failed statement aborts the **whole** transaction, so every query after it answers
`SQLSTATE[25P02]: current transaction is aborted` -- including the assertions that were the point of
the test. MySQL and SQLite tolerate it, so a plain `expect(...)->toThrow(QueryException::class)`
followed by more queries passes on three of the four matrix drivers and fails only on the fourth.

**MySQL and MariaDB are the mirror image, and a savepoint breaks them.** They implicitly commit on
DDL, so after a `Schema::create` the transaction Laravel still counts is already closed on the
server. A savepoint issued there is written into autocommit and discarded at once, and the rollback
then fails with `SQLSTATE[42000]: 1305 SAVEPOINT trans2 does not exist`. They need no savepoint,
because a failed statement poisons nothing.

So exactly one driver needs the savepoint, and it is the one whose two behaviours combine:
PostgreSQL keeps the transaction open across DDL **and** aborts it on a failed statement. Both
follow from transactional DDL.

`DB::transactionLevel()` cannot make that decision: after MySQL's implicit commit it still reports
the transaction Laravel opened, so it reads the same on the driver that needs a savepoint and the
driver that must not have one. The driver name is the discriminator:

```php
function expectedFailureNeedsSavepoint(string $driver, int $transactionLevel): bool
{
    return $driver === 'pgsql' && $transactionLevel > 0;
}
```

**Assert that predicate for every driver, not just the one the leg runs.** It is a pure function, so
a SQLite leg can assert that MySQL gets no savepoint and PostgreSQL does -- which is the only guard
here that can fail on a driver the current run has no server for. Both of this file's CI failures
were invisible to every leg that was green at the time.

Observing it has one trap of its own: `Connection::run()` calls `logQuery` only after the statement
succeeds, so **a query that throws never reaches a `DB::listen` listener.** A guard that asserts the
query log contains the failed statement asserts nothing. Prove the listener is live with a query
that succeeds, and scope the listener to the call under test -- collecting from the top of the test
also catches the savepoints `LazilyRefreshDatabase`'s own migration run emits, which appear only
when no earlier test in the process has migrated yet.

`tests/Feature/TwoFactorMigrationTest.php` is the worked example. Both of its constraint assertions
were written the plain way, passed locally, and failed in CI on the PostgreSQL leg alone.

**The package's own code needs the same rule, because a caller can hold a transaction.**
`AccountLockout` and `SessionStates` turn a missing table into an error that names the remedy, by
catching the failure and asking the schema whether the table exists. On PostgreSQL inside a
caller's transaction (account deletion runs one) that second query met an aborted transaction, so
the raw error escaped instead. Both run their queries through `Support\Savepoint::around()`, which
applies the predicate above, and `tests/Feature/SavepointTest.php` asserts it for every driver.
The session test missed this, because a `QueryException` is a `RuntimeException` whose message
names the table: assert `not->toBeInstanceOf(QueryException::class)` when the translation is the
point.

## The rate limiter lives in the cache, which the database refresh does not reset

A test that exercises a limit must flush the cache itself. `LazilyRefreshDatabase` rolls the
database back between cases and leaves the cache alone, so a second case inherits the first's spent
budgets — and a positional `throttle:n,m` keys a guest on `domain|ip` with no route in it, so every
guest route in a group that uses one shares one counter. The symptom is a `429` with the message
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
