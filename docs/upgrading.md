# Upgrading

Breaking changes, and what to do about them. Versions not listed here need no action.

**From 0.7.0**, read
[Code confirmation, queued sign-in codes and breach outages](#code-confirmation-queued-sign-in-codes-and-breach-outages).

**From 0.6.1 to 0.7.0**, read
[The second security pass](#the-second-security-pass).

**From 0.6.0 to 0.6.1**, read
[Passkeys under two models of one row](#passkeys-under-two-models-of-one-row) and
[Tokens and verification under two models of one row](#tokens-and-verification-under-two-models-of-one-row)
if two entries in `auth.providers` name models over the same table. Otherwise there is nothing to do.

**From 0.1.x to 0.2.0**, every section from [PHP 8.5](#php-85) to
[Coming from `laranail/otp`](#coming-from-laranailotp) applies. The last two sections,
[Explicit service dependencies](#explicit-service-dependencies) and the move of social login, belong
to 0.1.x.

**From 0.5.2 to 0.6.0**, read every section from
[Core-only installs no longer mount Fortify's root web routes](#core-only-installs-no-longer-mount-fortifys-root-web-routes)
to [Smaller changes in the security release](#smaller-changes-in-the-security-release).

**From 0.4.0 to the next release**, read
[One-time passwords run on `laranail/otp`](#one-time-passwords-run-on-laranailotp). It needs one
Composer line and changes no route, column, setting or response.

**From 0.3.0 to the next release**, read
[The rollback guard is a listener](#the-rollback-guard-is-a-listener),
[Password facts live in the password state row](#password-facts-live-in-the-password-state-row) and
[One password package replaces two](#one-password-package-replaces-two).

**From 0.2.2 to the next release**, read
[A registration policy and disabled accounts](#a-registration-policy-and-disabled-accounts).

**From 0.2.1 to 0.2.2**, read
[Unverified accounts are claimed, and cannot enrol](#unverified-accounts-are-claimed-and-cannot-enrol).

**From 0.2.0 to 0.2.1**, only
[Constructors gain password collaborators](#constructors-gain-password-collaborators) applies, and
only to an application that extends or constructs those classes itself. Both new password features
are off by default.

## Account columns and soft deletes

Run `php artisan migrate`. With `run_migrations` set to `false`, publish the migration first:

```bash
php artisan vendor:publish --tag=laranail::authkit-accountable-upgrade-migrations
```

- Five tables gain `accountable_type` and `accountable_id` (a morph to the account). They were
  digest-only before, so a database copy now links sign-in attempts and sessions to user ids.
- Login attempts, username history, security answers and passkeys are soft deleted. Queries you run
  against those tables directly need `whereNull('deleted_at')`.
- One-time codes, session states and lockout counters are still destroyed, and account deletion
  still removes every row.

## Code confirmation, queued sign-in codes and breach outages

- **An emailed code no longer confirms or unlocks for every account**, only a passwordless one. With
  no laranail/password installed, a provider-created account has nothing recorded: install it, or
  set `password_confirmation.restrict_email_code` to `false`.
- **Passwordless sign-in codes are queued.** Run a queue worker, or set
  `passwordless.queue_delivery` to `false`.
- **An unanswered breach lookup is logged** and dispatches `BreachCheckUnavailable`;
  `passwords.report_breach_outage` set to `false` restores the silence.
- `SendTwoFactorCode` and `Services\PasswordConfirmations` gain constructor parameters; resolving
  them from the container needs nothing.

## The second security pass

Behaviour that changes:

- **Sign-in identifiers.** With the Eloquent provider, an identifier in another case or with
  surrounding space signs in to the account stored lowercased. A spelling only the database
  collation equates with the stored one (an accent, a full-width letter) is refused.
- **Wrong passwords count.** Two-factor enrolment and provider linking now refuse a locked account,
  and every place that asks for a password counts a wrong one toward lockout. Changing the password
  and deleting the account allow ten wrong ones an hour.
- **Browsers are signed out** after an email change on every session driver, and after the first
  password of a password-less account is set. The email change mark is kept in the cache.
- **Session limits reach Passport tokens.** With `sessions.idle_lock_minutes` or
  `absolute_lifetime_minutes` set, Passport clients now meet them: an old token may be locked or
  expired on its first request after upgrading.
- **A password change** ends outstanding reset links and pending second-factor challenges, in the
  browser as well as the API.
- **A registration controller behind another guard** no longer signs the new account in there when
  that guard's provider holds other accounts.

If you construct these classes yourself or extend them, their constructors take more collaborators:
`AuthenticateSessions`, `RequireActiveAccount`, `EmailChange`, `SessionStates`, `DeleteUser`,
`UpdateUserPassword`, `IdentityLinking`, `AttemptEmailPasswordLogin`, `StartPasswordlessLogin` and
`CompletePasswordlessLogin`. `AbstractVerifyEmailController::__invoke()` takes
`SharedAccountVerifyEmailRequest`, a subclass of Fortify's request.

## Tokens and verification under two models of one row

- **Sanctum tokens are revoked through either class.** A password change or reset, an email change,
  account deletion and account claiming made through `PassportUser` now end the `User` class's
  Sanctum tokens. Tokens an earlier release left behind are still live: review them, and delete
  those of deleted accounts.
- **Verification is read from either class.** If `User` implements `MustVerifyEmail`, an unverified
  account is now refused through `PassportUser` too: passkey registration, two-factor enrolment,
  provider linking and, with `login.require_verified_email`, sign-in. Check accounts that never verified for passkeys or a second factor
  added through the second class.

## Passkeys under two models of one row

This applies when two `auth.providers` models share a table, such as `User` and `authkit-oauth`'s
`PassportUser`. No migration is needed: stored rows keep their `passkeyable_type`, and both are now
read ([Passkeys](passkeys.md#two-models-over-one-row)).

Before upgrading, check the rows an earlier release may have left, because a passkey that was hidden
starts working again:

- **Accounts deleted through one class** may still have the other class's passkeys. With soft
  deletes, restoring such an account would bring them back. Delete the passkeys of deleted accounts.
- **Accounts claimed by their address's owner** may still carry a passkey the earlier registrant
  added through the other class. Review accounts that hold passkeys of both types, and delete any
  the owner does not recognise.

```sql
-- Passkeys whose account is gone (add `OR u.deleted_at IS NOT NULL` with soft deletes).
SELECT p.* FROM passkeys p
LEFT JOIN users u ON u.id = p.passkeyable_id
WHERE p.passkeyable_type IN ('App\Models\User', 'App\Models\PassportUser') AND u.id IS NULL;

-- Accounts holding passkeys under both classes.
SELECT passkeyable_id FROM passkeys
WHERE passkeyable_type IN ('App\Models\User', 'App\Models\PassportUser')
GROUP BY passkeyable_id HAVING COUNT(DISTINCT passkeyable_type) > 1;
```

Use your own class names, or morph map aliases, and check the escaping your database wants for a
backslash.

## Core-only installs no longer mount Fortify's root web routes

`laranail/authkit` now calls `Fortify::ignoreRoutes()` during registration. A core-only install no
longer exposes Fortify's application-root `POST /login`, `/logout`, password confirmation, profile,
password, email-verification or passkey routes. Those routes bypassed AuthKit's TOTP challenge and
durable account lockout. The core REST API and `laranail/authkit-preset`'s prefixed browser routes
are unchanged.

An application that relied on Fortify's root routes without the preset must mount its own browser
routes explicitly, or adopt the preset. AuthKit's password and account checks remain bound into
Fortify's sign-in and confirmation actions for explicitly mounted Fortify routes, but Fortify's own
login pipeline still does not enforce AuthKit's TOTP challenge or durable account lockout.
## Unknown identifiers count toward a decoy lockout

With account lockout enabled, password sign-in now records failures for identifiers that resolve no
account under a decoy counter in the same lockout table. Previously a known account crossed the
threshold with a `locked`/`429` response while an unknown identifier always answered `failed`/`422`,
so the response revealed whether an account existed. A decoy uses the same threshold, duration,
transaction and storage, and its key is an HMAC-SHA256 digest of the guard and the lowercased,
trimmed identifier using `app.key`; the table still stores no raw submitted identifier. A decoy
emits no `AccountLocked` or `AccountUnlocked` event. `AuthenticationFailed` still fires with reason
`locked` once the decoy reaches its threshold, matching a known account.

- **`AccountLockoutInterface` gains two methods**:
  `retryAfterUnknownIdentifier(string $identifier, string $guard): int` and
  `recordUnknownIdentifierFailure(string $identifier, string $guard): int`. A custom
  implementation of the interface must add both; a decorator must add both as forwards to `$inner`,
  as it does every other method. `Services\AccountLockout` implements them.
- **Unknown identifiers now create lockout rows.** They are inert decoy rows: they never resolve to
  an account, cannot be cleared by a password reset, and are orphaned if `app.key` rotates. A
  deployment that inspects the lockout table for real account counters should account for them.
- **A response is still observable for an account someone else already locked.** That account
  answers `locked` on its first attempt while an untouched unknown identifier answers `failed`.
  Triggering the threshold yourself no longer distinguishes the two. See
  [Account lockout](account-lockout.md) for this and the targeted-lockout tradeoff.

## API tokens are held to their abilities

Every protected API route now asks for `user:read`, `user:update-profile` or
`user:update-password` (see [API routes](api-routes.md)). A token without it gets `403` with
`data.reason: insufficient_token_abilities`. A wildcard token is unaffected. Logout asks for
nothing: a token may always revoke itself. Password confirmation accepts either `update` ability.

- If `laranail.authkit.tokens.abilities` is missing from a published config, is empty or is not an
  array, new tokens now carry **no** abilities. Add the three above (or `*`, knowingly).
- Tokens already issued with your own ability names lose AuthKit's endpoints: reissue them.
- In tests, `Sanctum::actingAs($user)` mocks a token with no abilities: pass the ones needed.

## Email and profile changes need a password confirmation

`POST`, verify and `DELETE` on `/user/email-change` and `PUT /user/profile-information`, even for a
name alone, answer `423` until `POST /user/confirm-password` succeeds. Confirming a new address
revokes every token, the caller's included, so the client signs in again, and ends other sessions
(database session driver only).

## Single-use flows need a lock-capable cache

With the `apc`, `session` or `storage` cache store, two-factor confirmation, challenges and identity
linking now refuse (`503` on the API challenge). Run `php artisan laranail::authkit.doctor`. To keep
the unlocked behaviour, set `laranail.authkit.single_use.require_lock` to `false`.

## Smaller changes in the security release

- `verifyChallenge()` on `TwoFactorAuthenticationInterface` takes `?string $guard`, and
  `LogoutOtherBrowserSessionsInterface::execute()` takes `?string $guard`. Custom implementations
  must add them.
- `AttemptEmailPasswordLogin`, `PasswordConfirmations`, `TwoFactorAuthentication`,
  `UpdateUserPassword`, `EmailChange` and the two logout actions have new constructor arguments.
- An account with a second factor keeps its failure count until the factor succeeds; a correct
  password alone no longer clears it.
- A custom passkey model is not checked by owner type. AuthKit binds `VerifyPasskey` and the vendor
  passkey login and registration controllers to its own subclasses.
- A core-only application that relied on the `login` route name for guest redirects must define one.

## One-time passwords run on `laranail/otp`

`laranail/authkit` requires `laranail/otp ^0.2` again (`^0.2 || ^0.3` since 0.5.1, `^0.2 || ^0.3 || ^0.4` since 0.5.2), and `Services\OneTimeCodes` forwards to otp's
`Codes\CodeStore` for storing, hashing, attempt counting and consuming. Nothing you call changes: the
methods, the `authkit_one_time_codes` table, the `laranail.authkit.one_time_codes.*` settings, the error
messages and the stored hashes are as they were, and a row written by 0.4.0 still validates.

1. **Declare the repository.** Composer ignores a dependency's own `repositories`, and the family
   resolves `laranail/*` from git rather than Packagist, so the application's `composer.json` gains
   the otp entry beside the ones it already has:

   ```json
   { "type": "vcs", "url": "https://github.com/laranail/otp.git" }
   ```

2. **Run `php artisan migrate`.** otp's own migrations now load too, and create `otps`, `otp_secrets`
   and `otp_recovery_codes`. authkit does not use them; set `OTP_SECRETS_MIGRATE=false` and
   `OTP_RECOVERY_MIGRATE=false` to skip the last two. The `otps` table is created regardless.
3. **Know what else is now registered.** otp's `Otp` facade, the `laranail.otp` container binding,
   `laranail.otp.*` configuration, its `laranail::otp.*` commands and the `laranail-otp-*` middleware
   aliases exist because the package is installed. authkit still ships no `Otp` facade of its own.

Two behaviours differ, both from otp's store:

- A code typed in an alphabet with no lower case is read case-insensitively, and Crockford's `O`, `I`
  and `L` read as `0`, `1` and `1`. 0.4.0 compared them exactly.
- An unknown identifier now costs one extra query, so it takes as long as a wrong guess.

Separately, `two_factor_secret` and `two_factor_recovery_codes` written by one of Fortify's own actions
(which serialise the string before encrypting) were read as a wrong secret and an empty code list. They
now read correctly, so an account enabled through Fortify keeps its secret and codes.

What did not move: the send limits, the channel registry, the delivery events, TOTP verification, recovery
codes and the code-field rules stay in authkit, on purpose. Their cache keys, event classes and messages are
public in effect, and otp's equivalents differ in shape.

## The rollback guard is a listener

The refusal of a destructive `migrate:rollback` moved out of each migration's `down()` and into a
listener on the migrator's `MigrationStarted` event, from laranail/package-tools 0.1.18. Nothing you
configured changes: `laranail.authkit.rollback.allowed` and `AUTHKIT_ROLLBACK_ALLOWED` are the same
switch, and the same four environments are permitted.

- **`laranail/package-tools` must be `^0.1.18`.** `composer update laranail/package-tools` does it.
- **`Support\RollbackGuard` is removed.** Call nothing in its place: the listener refuses a rollback
  for you, and `Support\MigrationGuards::forOperation()` is the package's own handle on the same guard
  if code of yours needs to ask it.
- **A migration you published before this release must be republished.** Its `down()` still calls
  `RollbackGuard::assertPermitted()`, so rolling it back stops with "class not found" in every
  environment, which refuses the rollback rather than allowing it. The listener finds a file inside
  the package by where it lives, and a file you published into your own `database/migrations` only by
  `#[Destructive]` on its class, which the published migrations now carry. Republish them
  (`php artisan vendor:publish --tag=laranail::authkit-table-migrations` and the others, with
  `--force`), or delete the one line from your copy.
- **The refusal reads differently.** It now says `laranail/authkit refuses to roll back <migration>
  during a rollback in the "production" environment: <what is at stake>, ...`, and names
  `AUTHKIT_ROLLBACK_ALLOWED=true` as before. Match on `Simtabi\Laranail\Package\Tools\Exceptions\MigrationRefused`,
  which extends `RuntimeException`, rather than on the wording.
- **It is stricter in one place.** The listener guards by location, before `down()` runs, so the
  two-factor upgrade migration (whose `down()` does nothing) and the token migration when Sanctum
  owns the table (where it does nothing) are now refused in production too. Set
  `laranail.authkit.rollback.allowed` for the rollback that means to include them.
- **`ci`, `e2e`, `sandbox` and similar are still refused.** package-tools permits them by default;
  authkit does not. Add the ones you rebuild to `laranail.authkit.rollback.environments`. An
  application whose published config predates that key keeps the four, because the provider fills
  the list in.

## Password facts live in the password state row

Whether an account's password was chosen, and whether a change is forced, are now kept in
laranail/password's `laranail_password_states` row, one per account, instead of two columns on the
users table. **The columns are no longer read or written, and the migration that added them is gone.**

- **Install laranail/password**: `composer require laranail/password`, then `php
  artisan migrate`, which creates `laranail_password_states`. The package needs 0.1.0 or later, the first
  release that ships it. It stays a suggestion, not a requirement: without it nothing stores
  either fact, `chosen()` answers null, no account reads as flagged, and flagging one fails saying
  what to install.
- **The migration and its tag are removed**: `database/migrations/password-change/...add_password_columns_to_users_table.php`
  and `laranail::authkit-password-change-migrations`. One you already published and ran stays in your
  `database/migrations`, and its columns stay on your users table, but nothing reads them. Move what
  they held across before you upgrade, and drop the columns yourself afterwards; nothing here drops them:

  ```php
  User::query()->whereNotNull('password_set_at')->orWhereNotNull('password_change_required_at')
      ->eachById(function (User $user): void {
          $user->passwordState()->updateOrCreate([], [
              'set_at'             => $user->password_set_at,
              'origin'             => $user->password_set_at !== null ? 'chosen' : null,
              'change_required_at' => $user->password_change_required_at,
          ]);
      });
  ```

  `passwordState()` needs the `HasPasswordHistory` trait on the model. Write `origin` as `chosen` only
  where `password_set_at` is set, which is exactly what that column recorded. An account you do not
  move reads as never recorded and unflagged, so move flagged accounts first.
- **A claim now clears a forced-change flag.** Claiming an account purges what is remembered about its
  password, which now includes the state row, and then records the password the claim wrote as one
  nobody chose. Before, a flag the account carried survived a claim. It cannot be satisfied by the
  password it was about, which no longer exists.
- **An account whose origin nobody recorded has its replaced password remembered** when
  `passwords.history` is on, where an empty column said it was not. Remembering a
  password nobody can type does no harm; not remembering one somebody did would.
- **Deleting an account removes its state row**, beside the history it already removed.
- **Run the migration before the first request that registers or changes a password.** Once the
  package is installed those requests write the state row, and a missing table is an error, not a
  silent skip. `php artisan laranail::authkit.doctor` checks the table when
  `passwords.require_change_when_breached` is on.

## One password package replaces two

`laranail/password-tools` and `laranail/password-history` are replaced by one package,
`laranail/password`. Both switches work as before — `AUTHKIT_PASSWORD_STRENGTH` and
`AUTHKIT_PASSWORD_HISTORY` — and authkit's own interfaces are unchanged, so an application that
only sets those env keys has nothing to do beyond the install.

```diff
-composer require laranail/password-tools laranail/password-history
+composer require laranail/password
```

Replace the two VCS repository entries with one, and publish and migrate again: the tables are
renamed, so the new migrations create new ones.

```bash
php artisan vendor:publish --tag=laranail::password-config
php artisan migrate
```

### What actually changes for a consumer

**`keep` defaults to 0, where it used to be 5.** This is the one that will catch an application
silently: with no `keep`, the archive is written but the reuse check reads nothing, so
`AUTHKIT_PASSWORD_HISTORY=true` on its own refuses no password at all. Set it:

```php
// config/laranail/password.php
'policy' => [
    'keep' => env('LARANAIL_PASSWORD_KEEP', 5),
],
```

**The config key is `laranail.password.policy.keep`, not `laranail.password.keep`.** The policy
values are nested under `policy`; `minimum_score`, `minimum_length`, `keep` and `maximum_age_days`
all live there. A read at the old flat path returns null and the package runs on its default.

**The strength floor's env key is `LARANAIL_PASSWORD_MINIMUM_SCORE`**, not
`LARANAIL_PASSWORD_TOOLS_MIN_SCORE`.

**The tables are `laranail_password_history` and `laranail_password_states`**, replacing
`password_histories` and `password_states`. An application that queried them directly, or wrote its
own store, follows the rename table in
[laranail/password's own upgrade notes](https://github.com/laranail/password/blob/main/docs/upgrading.md),
which lists every one of the 31 public classes.

**`origin` is cast to an enum.** `$state->origin` is a `PasswordOrigin`, not the string `'chosen'`.
Code comparing it to a string stops matching — silently, because a string is never equal to an enum
rather than being an error.

**The state repository is its own binding.** It used to be a capability of the history store,
discovered with `instanceof`; `StateRepository::class` is now bound separately. An `instanceof`
check against the history repository answers false forever, so a mechanical rename of that check
makes every state read return null while reporting the package as absent.

**The model observer is gone.** `PasswordChangeObserver` is removed, not deprecated. authkit never
used it — it records each change itself, inside the transaction that writes the new password — so
this affects only an application that registered it directly. Record the change explicitly instead.

### What does not change

The failure behaviour is the same, and deliberately so: a history that cannot be **read** refuses
the change with a message on the field (`on_store_error=fail`, the default), and one that cannot be
**written** leaves the old password in place, because the hash is remembered in the transaction
that writes the new one. `degrade` is still the opt-out.

## A registration policy and disabled accounts

Nothing changes until you set something: registration stays open and no account is disabled.

- Eight classes take more constructor collaborators, appended last. A subclass that overrides
  the constructor passes it on:

  | Class | New last parameter |
  | --- | --- |
  | `Actions\IssueTokenForUser` | `AccountStatusInterface $accounts` |
  | `Actions\LoginUser` | `AccountStatusInterface $accounts` |
  | `Actions\CreateNewUser` | `RegistrationPolicyInterface $registration`, then `ChosenPasswordsInterface $chosenPasswords` |
  | `Actions\ResetUserPassword` | `ChosenPasswordsInterface $chosenPasswords`, then `PasswordHistoryInterface $history` |
  | `Actions\UpdateUserPassword` | `ChosenPasswordsInterface $chosenPasswords`, then `PasswordHistoryInterface $history` |
  | `Actions\DeleteUser` | `PasswordHistoryInterface $passwordHistory` |
  | `Actions\ClaimAccount` | `PasswordHistoryInterface $passwordHistory` |
  | `Actions\Fortify\AttemptToAuthenticate` | `AccountStatusInterface $accounts` |

- `AuthKit::passwordRequirements()` returns one more key, `scores_strength`. A test asserting the
  whole array adds it. Password history and strength scoring are both off until you switch them on.

- `PasswordConfirmationsInterface` gains
  `confirmWithCode(Request $request, Authenticatable $user, string $code): int` and
  `checkCode(Authenticatable $user, string $code): void`, and `SessionStatesInterface` gains
  `unlockWithCode(Request $request, Authenticatable $user, string $code): SessionVerdict`, and
  `BrowserSessionsInterface` gains
  `deleteFor(Authenticatable $user, array $handles, ?string $currentSessionId = null): int`. An application that
  binds its own implementation adds it; `Services\PasswordConfirmations` takes
  `OneTimeCodesInterface`, `OneTimeCodeIdentity` and `OneTimeCodeLimitsInterface`, appended last.
- `AuthKit::accountMiddleware()` now includes `laranail-authkit-active`. A route list asserted
  against it gains one entry.
- With authkit-social-login, `registration.enabled` set to `false` now also stops a provider
  sign-in from creating accounts. Set `registration.providers` to `true` to keep provider sign-up.

## Unverified accounts are claimed, and cannot enrol

Applies only when the user model implements `MustVerifyEmail`. Nothing changes for a verified
account, or for a model without the contract.

- **A password reset or an emailed sign-in code on an unverified account now removes** its
  passkeys, second factor, tokens, sessions, pending email change and sign-in history, and marks
  the address verified. Until now an unverified user who had enrolled a factor kept it through a
  reset; they enrol again after it.
- **Two-factor enrolment and passkey registration answer `403`** for an unverified account, and
  identity linking refuses with `IdentityLinkFailure::EmailUnverified`. A user who enrolled before
  verifying keeps what they enrolled until the claim above. Send unverified users to verification
  first; the preset does.
- **Constructors:** `ResetUserPassword` and `CompletePasswordlessLogin` gain a
  `ClaimAccountInterface` as their last parameter. Both are resolved from the container, so only an
  application that constructs or extends them itself needs to pass it.
- **A listener on `AccountClaimed` runs inside the claim's transaction**, so one that throws now
  fails the reset or sign-in that triggered it.

See [pre-registered accounts](pre-registered-accounts.md).

## Constructors gain password collaborators

Unicode normalisation and the forced password change are decided by two new contracts, which these
classes now take in their constructors. The container supplies both, so `app(TheClass::class)` and
injection need nothing. A subclass with its own constructor forwards them to the parent; code that
builds one with `new` passes them.

| Class | Gains |
| --- | --- |
| `Actions\AttemptEmailPasswordLogin` | `PasswordNormalizerInterface`, `PasswordChangeRequirementsInterface` |
| `Actions\UpdateUserPassword` | `PasswordNormalizerInterface`, `PasswordChangeRequirementsInterface` |
| `Actions\ResetUserPassword` | `PasswordNormalizerInterface`, `PasswordChangeRequirementsInterface` |
| `Actions\LogoutOtherBrowserSessions` | `PasswordNormalizerInterface` |
| `Services\UserProvisioningService` | `PasswordNormalizerInterface` |

`DeleteUser`, `PasswordConfirmations` and `IdentityLinking` gain the normaliser too, but are `final`.
`UpdatePasswordRequest::rulesFor()` gains two optional arguments, so existing calls are unchanged.

## PHP 8.5

The floor is now `^8.5`. A PHP 8.4 application stays on the previous release.

## Fortify 1.43 and passkeys 0.3

The Fortify floor is `^1.43`, and `laravel/passkeys` is required directly at `^0.3`. The token API
relies on 0.3 turning a failed passkey assertion into a validation error. An application on Fortify
1.38 to 1.42 updates both together:

```bash
composer update laravel/fortify laravel/passkeys --with-dependencies
```

## Account lockout is on by default

Lockout now ships on, at 100 consecutive password failures per account, the ceiling NIST SP
800-63B-4 sets. It was off, with a threshold of 5 and a 15-minute lock. At the threshold the password
is now disabled until it is reset or changed, as NIST requires: time alone no longer lifts a lock.
It needs its own table, and sign-in fails closed
until the table exists, so run `php artisan migrate` **before** deploying this release: the
package now hands the migrator its own migrations (see below).

An application that already published it needs nothing more. To defer, set
`AUTHKIT_LOCKOUT_ENABLED=false`.

- **A published `config/laranail/authkit.php` keeps its own `lockout` block.** Laravel merges a
  package's defaults one top-level key deep, so a copy published before this release still reads
  `enabled` false, 5 attempts and 15 minutes. Update that block, or delete it to take the shipped one.
- **A timed lock is still available.** `AUTHKIT_LOCKOUT_DURATION_MINUTES` is now unset by default,
  meaning no expiry. An `.env` that sets it, as the old docs showed, keeps a timed lock; remove it to
  follow NIST. An application that relied on the old threshold of 5 sets
  `AUTHKIT_LOCKOUT_MAX_ATTEMPTS=5`.
- **`data.retry_after` can be null.** JSON clients must handle `429` with `status: locked`; a lock
  with no expiry answers `retry_after: null` and no `Retry-After` header. `AccountLockout::retryAfter()`
  returns `AccountLockout::UNTIL_RESET` for it, which is above zero, so a `> 0` check still refuses.
- **A reset flow of your own must lift the lock.** `ResetUserPassword` and `UpdateUserPassword` do it
  themselves. Code that saves a new password another way calls
  `$lockout->clear($user, 'web', 'password_reset')` afterwards.
- **`UpdateUserPassword`'s constructor gains `AccountLockout`**, as `ResetUserPassword`'s does (see
  [A password reset signs every other browser out](#a-password-reset-signs-every-other-browser-out));
  a subclass that calls `parent::__construct()` passes it.
- A test suite that signs users in needs the table too; see
  [testing](testing.md#account-lockout-in-your-own-suite).

## API throttles are named limiters

Every throttled API endpoint now names a limiter, `laranail-authkit-<endpoint>`, whose budget is
`laranail.authkit.throttles.<endpoint>`; the defaults are the numbers the routes carried before. See
[API routes](api-routes.md#throttles) for the table.

- **Code that matched the route middleware string** (`throttle:10,1,authkit-register:`) now sees
  `throttle:laranail-authkit-register`.
- **A limiter replaced under an old name keeps working.** `authkit-two-factor-challenge`,
  `authkit-passwordless` and `authkit-one-time-code-send` are deprecated but still registered, and the
  renamed limiter defers to a replacement registered under the old name. Move the replacement to the
  new name before 1.0.
- **A published config without a `throttles` block** gets the shipped one, since Laravel merges a
  package's defaults one top-level key deep.

## Account routes check for a locked session

The account, token, browser-session, two-factor management, password-confirmation and
email-verification API routes now carry the `laranail-authkit-unlocked` middleware, which reads
`authkit_session_states` on every request. Every session setting is off until set, so nothing is
locked and nothing expires, but the table must exist.

- **`php artisan migrate` creates it**, as it creates the package's other tables.
- **With `AUTHKIT_RUN_MIGRATIONS=false`**, publish and run it before deploying, or those routes
  answer 500 with an error naming the table:

  ```bash
  php artisan vendor:publish --tag=laranail::authkit-session-migrations
  php artisan migrate
  ```

- **The table gains a row for every token and browser that uses those routes.** Schedule
  `model:prune --model="Simtabi\Laranail\AuthKit\Models\SessionState"`; see
  [sessions](sessions.md#pruning-the-table).
- **Turning on `AUTHKIT_SESSIONS_IDLE_LOCK_MINUTES` in the same deploy** locks every token issued
  longer ago than that on its next use, because a credential seen for the first time counts its idle
  time from when it was issued. Its user enters their password once.
- **Your own routes are unaffected** until you add `AuthKit::unlockedMiddleware()` to them.

## `BrowserSessionsInterface` gains `deleteOldestFor()`

The cap on browsers per account (`AUTHKIT_SESSIONS_MAX_PER_ACCOUNT`) ends the least recently active
sessions through `deleteOldestFor(Authenticatable $user, int $keep): int`. An application that binds
its own `BrowserSessionsInterface` adds the method; one that only decorates the shipped service
needs nothing. Return `0` from it to keep browsers uncapped while tokens are capped.

## `php artisan migrate` creates every table

The package now hands the migrator its own migrations. The next `php artisan migrate` creates every
table the package uses that the application does not have yet: `authkit_account_lockouts`,
`authkit_one_time_codes`, `passkeys`, `authkit_login_attempts`, the two-factor columns on
`laranail.authkit.two_factor.table`, and Sanctum's `personal_access_tokens` when there is none.

- **Migrations you already published and ran are not run again.** A published copy keeps the
  shipped file name, which is what the migrator records.
- **A copy you published and renamed would run twice** and fail on an existing table. Restore the
  shipped name, or set `AUTHKIT_RUN_MIGRATIONS=false` and keep running your own copies.
- **The two-factor columns alter the application's `users` table** if they are missing, which on a
  large MySQL or MariaDB table is worth scheduling. Fortify's own columns are left alone.
- **An existing `personal_access_tokens` is never touched**, whether `install:api` or
  `sanctum-migrations` made it; rolling back the package's migration leaves it in place.

## Verification results must be used

The methods that decide whether a request passes carry PHP 8.5's `#[\NoDiscard]`:
`AttemptEmailPasswordLogin::execute()`, `CompletePasswordlessLogin::execute()`,
`OneTimeCodes::validate()`, `Turnstile::validate()`, and `TwoFactorAuthentication`'s
`verifyChallenge()`, `verifyStepUp()`, `verify()` and `confirm()`. A call whose result is ignored now
raises a warning, which Laravel turns into an exception. Use the result; where ignoring it is
deliberate, as in a test that burns attempts, write `(void) $codes->validate(...)`.

## New passwords follow NIST SP 800-63B-4

Registration, reset and password change now validate against `docs/passwords.md`'s policy instead
of `Password::default()`: at least 15 characters, at most 64, no composition rules, and refusal of
common, repetitive and breached passwords and of the account's own details. **Existing passwords keep
working**; only a password being set is checked.

Three things may need action:

- **An application with its own `Password::defaults()`** keeps it with one line:
  `AUTHKIT_PASSWORD_POLICY=application`.
- **Outbound requests.** The breach check calls `api.pwnedpasswords.com` with five characters of the
  password's SHA-1 hash. Where the server cannot reach it, set `AUTHKIT_PASSWORD_CHECK_BREACHED=false`;
  an unreachable service never blocks a sign-up either way.
- **Tests that register users with short passwords** now fail validation. Generate 15 characters or
  more, and fake the breach API (`Http::fake(['api.pwnedpasswords.com/*' => Http::response('')])`) so
  the suite never reaches the network.

## A password reset signs every other browser out

`ResetUserPassword` now deletes the account's rows from the sessions table, as a password change
already did for every session but the current one. Set `AUTHKIT_PASSWORD_RESET_ENDS_SESSIONS=false`
to keep them. Its constructor gains `BrowserSessionService`, the config repository and
`AccountLockout`; a subclass that calls `parent::__construct()` must pass all three.

## Security notices are sent by default

Applications now send mail when an account's password, email address, second factor, recovery
codes or passkeys change; an email change goes to the previous address. Make sure a mail transport
is configured, and that the user model uses `Notifiable`.

An application that already sends its own:

```env
AUTHKIT_SECURITY_NOTICES_ENABLED=false
```

## Vulnerable passkey libraries are refused

`composer.json` now conflicts with `web-auth/webauthn-lib` below 5.3.18, `spomky-labs/pki-framework`
below 1.6.4 and `spomky-labs/cbor-php` below 3.4.3, which arrive through `laravel/fortify` and
`laravel/passkeys`. An application whose lockfile pins an older one gets a resolution error on
`composer update`; run `composer update web-auth/webauthn-lib spomky-labs/pki-framework
spomky-labs/cbor-php`.

## The API login's dispatch seams answer one envelope

`Api\LoginController` overrides `store()` and answers all four `AuthStatus` cases itself, so the
parent's `passed()`, `failed()` and `throttled()` seams are unreachable through the shipped routes.
Nothing reached them, so nothing kept them in step, and they had drifted into answering an older
envelope. All three now forward to the live handlers.

**This changes nothing for any caller of the shipped routes.** `POST api/auth/login` answered the
live envelope before this change and answers the same one after it. If you call the package's API,
there is nothing to do.

**It is a breaking change for a subclass that does not override `store()`**, because the parent
dispatches to those seams and your consumers were receiving the older bodies:

| Status | Was | Is |
|---|---|---|
| Failed | `{"status": "failed", "message": "..."}` | `{"status": "failed", "data": {"message": "..."}}` |
| Throttled | `{"status": "throttled", "message": "...", "retry_after_seconds": 30}` | `{"status": "throttled", "data": {"retry_after": 30}}` |
| Passed | a token, with no second-factor gate and no `Cache-Control: no-store` | `apiPassed()`, which gates and sets the header |

Three things to act on if that describes you:

1. **Read `data.message` instead of `message`**, and `data.retry_after` instead of
   `retry_after_seconds`. The status code is unchanged in both cases (422 and 429).
2. **The throttled `message` is gone.** The live path never sent one, so unifying meant dropping it
   rather than adding it to every real response. Build the text client-side from the status, or
   override `throttledResponse()` to put it back — that method exists so you can.
3. **The `passed()` change is a security repair, not a preference.** That body minted a token with
   no two-factor gate, so a subclass reaching it handed a token to an account with a confirmed
   second factor on the password alone. If you were depending on its shape, you were depending on
   that hole; `apiPassed()` is what the shipped routes have always used.

To keep an old shape, override `failedResponse()` or `throttledResponse()` — each is `protected`
and is the single source its seam and `store()` both read. They live on
`AbstractAttemptEmailPasswordLoginController`, beside `lockedResponse()`; an override written
against `Api\LoginController` before they moved there still works, because the names, visibility and
signatures are unchanged.

`throttledResponse()` is also where the 429's `Retry-After` and `Cache-Control: no-store` headers are
set. If you override it, set them too, or re-add them to the response you return. Do not re-override `failed()` or
`throttled()` to rebuild a body: that is what allowed the drift this change closes.

## Email and SMS second factors

Nothing changes for an existing installation that uses TOTP only. Both new methods are off by
default (`laranail.authkit.two_factor.methods.email` and `.sms`), and `POST /user/two-factor` still
means TOTP when no `method` is sent.

Two changes are visible even without enabling them:

- **`POST /two-factor/challenge` is now registered whenever the API is enabled**, not only when
  `laranail.authkit.two_factor.enabled` is true. Previously a core-only installation answered
  `202 mfa_required` to an enrolled account and then had no route for the challenge token it had
  just issued. If your application relied on that endpoint being absent, gate it yourself.
- **The challenge and code endpoints use named rate limiters**
  (`authkit-two-factor-challenge`, `authkit-one-time-code-send`) instead of a bare `throttle:5,1`.
  The practical effect is that the challenge endpoint now allows the number of attempts it is
  configured for: a stacked `throttle` shares the group's guest counter, so the old limit refused
  the **second** attempt. Set `two_factor.challenge_attempts_per_minute` to change it.

`begin()` and `verify()` still work and are deprecated in favour of `beginTotp()` /
`beginChannel()` and `verifyChallenge()` / `verifyStepUp()`. The split exists because the proof
required depends on which step is being taken, and a boolean parameter switching that is two
methods.

To enable email codes:

```env
AUTHKIT_TWO_FACTOR_METHODS_EMAIL=true
```

SMS additionally needs a channel, which this package does not ship — see
[one-time codes](one-time-codes.md).

## The base users table carries `two_factor_method`

A `users` table created by authkit's base migration (`php artisan laranail::authkit.install-base`) now
includes `two_factor_method` as `string(20)` with a default of `none`, after Fortify's three
two-factor columns. **Nothing to do for an existing application**: the base migration creates a table
only when it is absent, so a database that already has `users` is left exactly as it is, and the
two-factor migration still adds the column to it. A new base installation no longer needs
`laranail::authkit-two-factor-migrations` published to enrol a factor.

One consequence worth knowing: rolling back the two-factor migration still drops `two_factor_method`,
including from a base table, because that migration cannot tell who created the column. Running it
again adds the column back. The rollback is refused outside local environments by the migration guard.

## `two_factor_method` is a string, not an enum

The column the two-factor migration creates changes from `enum('none', 'totp')` to
`string(20)` with a default of `none`, and the same migration relaxes an existing enum column in
place (releases up to 0.3.0 shipped these as two files). Publish the tag again and migrate:

```bash
php artisan vendor:publish --tag=laranail::authkit-two-factor-migrations
php artisan migrate
```

**Why.** `$table->enum()` compiles to a native `ENUM` on MySQL and MariaDB and to a `varchar` plus a
`CHECK` constraint on PostgreSQL and SQLite, so adding a method meant altering the application's own
users table through three different mechanisms — and on PostgreSQL one of them does not work at all.
`compileChange()` interpolates the column's type into `alter column … type …`, and for an enum that
type string is `varchar(255) check (…)`; PostgreSQL accepts a type and an optional `USING` there,
never a `CHECK`, so it fails on a syntax error. Even had it not, nothing dropped the existing
constraint, so the new method would still have been refused at runtime with a green migration behind
it.

Nothing is lost by the change. The enforcement given up was already absent on three of the four
supported drivers in practice: the package's suite had run the whole two-factor surface against a
plain string column since it was written, and every write goes through `Enums\TwoFactorMethod`,
which an architecture test now requires.

**The cost, per driver:**

| Driver | What the relax migration does | Cost |
|---|---|---|
| MySQL, MariaDB | `ENUM` → `VARCHAR(20)`, which crosses type families | `ALGORITHM=COPY`: a full table copy under a metadata lock |
| PostgreSQL | drops the `CHECK` constraints naming the column, by the name the catalog reports | catalog-only, instant |
| SQLite | rebuilds the table, which Laravel does for any `change()` there | proportional to table size |

Run it in a maintenance window on MySQL or MariaDB, or through `gh-ost` or
`pt-online-schema-change`. It detects the enum and is a no-op without one, so running it twice is
safe and a fresh install needs nothing.

**Rolling back refuses rather than truncating.** If any row holds a method the two-value enum cannot
store, `down()` throws and names the count. Disable those factors first; silently emptying the
column would disable a factor an account had enrolled, which is authentication state and not a
migration's to destroy.

## Coming from `laranail/otp`

> **Superseded for 0.5.** `laranail/otp` is a dependency again, so its facade, binding and configuration
> exist whenever authkit is installed; see
> [One-time passwords run on `laranail/otp`](#one-time-passwords-run-on-laranailotp). What follows
> describes the 0.2.0 move and its table of old and new names, which still holds for authkit's own classes.

`laranail/otp` is withdrawn, and its code store ships here. There is **no** compatibility package
and no forwarding alias: the bare `Otp` facade and the `otp` container key are not recreated,
because either hands back the collision a vendor-scoped name exists to prevent.

| `laranail/otp` | `laranail/authkit` |
|---|---|
| `Simtabi\Laranail\Otp\Services\OtpService` | `Simtabi\Laranail\AuthKit\Services\OneTimeCodes` |
| `Simtabi\Laranail\Otp\Models\Otp` | `Simtabi\Laranail\AuthKit\Models\OneTimeCode` |
| `Simtabi\Laranail\Otp\Facades\Otp` | none — inject or resolve `OneTimeCodes` |
| `app('laranail.otp')`, `app('otp')` | `app(OneTimeCodes::class)` |
| `getOtpValidationRules()` | `validationRules()` |
| `config('laranail.otp.length')` | `config('laranail.authkit.one_time_codes.length')` |
| `config('laranail.otp.validity')` | `config('laranail.authkit.one_time_codes.validity_minutes')` |
| `config('laranail.otp.characters')` | `config('laranail.authkit.one_time_codes.characters')` |
| `config('laranail.otp.max_attempts')` | `config('laranail.authkit.one_time_codes.max_attempts')` |
| `OTP_LENGTH`, `OTP_VALIDITY`, `OTP_CHARACTERS`, `OTP_MAX_ATTEMPTS` | `AUTHKIT_ONE_TIME_CODES_LENGTH`, `…_VALIDITY_MINUTES`, `…_CHARACTERS`, `…_MAX_ATTEMPTS` |
| the `otps` table | `authkit_one_time_codes`, or set `one_time_codes.table` to `otps` |

`generate()` and `validate()` are unchanged in signature and behaviour, and a stored hash computed
by `laranail/otp` still validates here: the HMAC inputs and the `app.key` keying are identical. So
an application with a populated `otps` table migrates by setting

```php
'one_time_codes' => ['table' => 'otps'],
```

in its published `config/laranail/authkit.php`, and does not move the rows. Do not publish the
one-time-code migration in that case — the table already exists.

Two behaviour differences to know about:

- **Settings are read per call, not captured once.** `laranail/otp` resolved all five values when
  the singleton was first built, so a setting changed afterwards had no effect. A test or an
  application that relied on changing one and re-resolving the service no longer needs to.
- **Invalid settings are reported later.** The checks moved onto the service with the settings, so
  a non-positive length or an empty character set raises `InvalidArgumentException` from the first
  call that needs it rather than at construction.

## Explicit service dependencies

Actions, HTTP controllers and Turnstile rules now receive their service contracts through
constructors so package guard checks can catch hidden dependencies. Laravel resolves these
automatically; application code should use `app(TheAction::class)` or inject the action's contract.
If you manually construct a class or override its constructor, supply its declared dependencies
and forward inherited ones to the parent. Use `app(TurnstileRule::class)` in manually built rule
arrays. Existing execution methods, result types and static support methods are unchanged.

Two classes an application may extend gained a constructor parameter in this release:
`Http\Controllers\Api\LogoutController` and `Services\TokenIssuerRegistry` each take a
`Contracts\SessionStatesInterface`. A subclass with its own constructor forwards it to the parent.

## Social login moved to `laranail/authkit-social-login`

Social login is no longer part of this package. Fifteen classes, the `socials` migration, the factory
and the `social` config block now live in
[`laranail/authkit-social-login`](https://github.com/laranail/authkit-social-login).

**Most of the mechanical part is a codemod:**

```bash
composer require laranail/authkit-social-login
vendor/bin/rector process app/ --config vendor/laranail/authkit/rector-migrate-social.php
```

Add `tests/` and anything else that names these classes.

### 1. Require the new package

`laranail/*` resolves through git, not Packagist, so the `repositories` entry is required as well as
the `require`:

```json
"repositories": [
    { "type": "vcs", "url": "https://github.com/laranail/authkit-social-login.git" }
],
"require": {
    "laranail/authkit-social-login": "^0.1"
}
```

### 2. The config key moved

`laranail.authkit.social.*` → `laranail.authkit-social-login.*`, in `config/laranail/authkit-social-login.php`. The bare `authkit-social-login` key is a deprecated fallback; migrate published configuration to the namespaced path.

```bash
php artisan vendor:publish --tag=laranail::authkit-social-login-config
```

**Your `.env` does not change.** `AUTHKIT_GOOGLE_CLIENT_ID` and every other provider variable keep
their names — only the config key moved. The one new variable is `AUTHKIT_SOCIAL_ENABLED`, which
defaults to `true` so an upgrade does not silently disable social login.

If you published `config/laranail/authkit.php`, delete its `social` block; nothing reads it now.

### 3. The migration publish tag now comes from the new package

`laranail::authkit-social-login-migrations` is published by `laranail/authkit-social-login` rather
than by the core. **The migration filename is unchanged**, so an
application that already ran it will not run it again.

### 4. Class names

Every moved class gains a `Social\` segment. The codemod above rewrites all fifteen:

| Before | After |
|---|---|
| `Simtabi\Laranail\AuthKit\Actions\SocialRedirectAction` | `Simtabi\Laranail\AuthKit\Social\Actions\SocialRedirectAction` |
| `Simtabi\Laranail\AuthKit\Enums\SocialProvider` | `Simtabi\Laranail\AuthKit\Social\Enums\SocialProvider` |
| `Simtabi\Laranail\AuthKit\Models\Social` | `Simtabi\Laranail\AuthKit\Social\Models\Social` |
| `Simtabi\Laranail\AuthKit\Http\Controllers\AbstractSocialRedirectController` | `Simtabi\Laranail\AuthKit\Social\Http\Controllers\AbstractSocialRedirectController` |
| …and the rest, under `Actions\`, `Contracts\`, `Services\`, `Support\` | |

### 5. If you extended the abstract social controllers

They now extend `AbstractAuthController` **through an explicit import** rather than same-namespace
resolution. Your subclasses need no change, but if you copied one, add:

```php
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractAuthController;
```

Without it PHP looks for `…\Social\Http\Controllers\AbstractAuthController`, which does not exist —
and the file parses cleanly, so the failure only appears when the class is loaded.

### 6. Dependencies you may now be missing

`laravel/socialite`, `socialiteproviders/manager` and `laranail/enumerator` are no longer required by
this package. If your application used them directly, require them yourself — installing
`laranail/authkit-social-login` also brings all three back transitively.

---

[← Docs index](../README.md#documentation)
