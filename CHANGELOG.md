# Changelog

All notable changes to `laranail/authkit` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `EmailAvailabilityInterface`: replace which addresses an email change treats as taken.

## [0.7.0] - 2027-01-05

### Added

- `accountable_type` and `accountable_id` on the lockout, session-state, login-attempt,
  username-history and security-answer tables, so a row names the account it belongs to. Rows written
  before the upgrade, and lockouts of identifiers that match no account, keep them null.
- Soft deletes on the login-attempt, username-history, security-answer and passkey tables. A removed
  passkey or replaced answer is kept, and ignored. Deleting or claiming an account still removes
  every row for good, as do the retention prunes.
- Security questions, off by default: preset or your own questions, hashed answers, a guess limit, and
  `SecurityQuestionsInterface`. Answers are removed when an account is deleted or claimed. Run
  `php artisan migrate` for the new `authkit_security_answers` table.
- `VerifyPasswordlessCodeInterface`: check a sign-in code for a caller that signs in its own way, such
  as a browser session.
- Extra sign-up questions, and what runs after them, declared with `AuthKit::configure()->signup()`.
  The account and its hooks are created in one transaction.
- Onboarding steps with `->onboarding()` and the `laranail-authkit-onboarded` middleware.
- `->exportData()` and `Support\AccountData`: an account's own data, without its credentials.
- `requireTwoFactor()`, `sessionTimeouts()`, `lockout()`, `maxSessions()` and `passwords()` inside `registerGuard()`, for one guard's users.
  `AuthKit::twoFactorRequired()` takes the guard, and `laranail-authkit-two-factor:required` asks
  only where the account's guard requires a factor.
- `registerGuard()` on the chain, in place of `registersImplementation()`.
- `GuardSetup::gates()`: declare which roles of a guard's users hold each ability. Only that guard's
  exact model passes, and an ability already defined is refused rather than replaced.
- `registersImplementation()` refuses a guard name other than letters, digits, hyphens and
  underscores.
- `sessions.idle_lock_by_account_alone`: an account's own idle lock can work with no application
  timeout. Off by default.
- `AuthKit::configure()`: one fluent chain, called from a provider's `register()`, for settings,
  behavior hooks, limits, `registersImplementation()` for one whole guard per call, table names, lockout, notifications, event listeners and logging,
  one-time code channels, identity providers, token issuers, passwordless, Turnstile, suspicious sign-in,
  and contract decorators, with enums for the names it takes. See `docs/extending.md`.
- `TokenContinuityInterface`, for the adapter that handles a refresh grant: the new token keeps its predecessor's lock, idle time and start, which a refresh otherwise reset.

### Changed

- Run `php artisan migrate` when upgrading. The sign-in, lockout and session features read the new
  columns. An application that set `run_migrations` to `false` publishes
  `laranail::authkit-accountable-upgrade-migrations` first.
- The tables above now link their rows to a user id, where they held only digests before.
- **Breaking for custom implementations:** `SessionStatesInterface::signedIn()` takes the guard as an optional second argument.
- With another guard still signed in, signing out keeps the session's other data and replaces only the session id. With one guard, the whole session is invalidated as before.
- `password.confirm` resolves to `RequireOwnPasswordConfirmation`, a subclass of Laravel's `RequirePassword`.
- **Breaking:** with the Eloquent provider, password sign-in accepts an identifier that differs from the stored value only in case or surrounding space. A spelling the database collation alone equates (accents, full-width forms) is refused. A sign-in in another case that a case-sensitive database refused before now succeeds, given the right password.
- **Breaking:** a locked account can no longer start two-factor enrolment or link a provider with its password. Changing the password and deleting the account stay open to a locked holder, and allow ten wrong passwords an hour per account before answering 429.

### Security

- An emailed code confirmed a password, and unlocked a session, for every account, including one
  with a second factor. Only a passwordless account may now: no password hash, or a password
  recorded as never chosen. `password_confirmation.restrict_email_code` set to `false` restores it.
- Passwordless sign-in answered a registered address later than an unregistered one, because only it
  sent mail inside the request. The code is now sent by an encrypted queued job, which needs a
  queue worker. `passwordless.queue_delivery` set to `false` sends inside the request.
- A breached-password lookup that got no answer accepted the password silently. It still accepts it,
  and now logs a warning and dispatches `BreachCheckUnavailable`
  (`passwords.report_breach_outage`).
- An account enrolled in two-factor by Fortify itself (a confirmed secret, no method) is asked for
  its code again. It read as having no second factor and signed in on the password alone.
- With several guards in one browser, they now stay separate. Signing in on one no longer unlocks another; a second factor or a password confirmation passed on one no longer counts for another; signing out, expiry and revocation end that guard only; and two accounts with the same id no longer share rate limits.
- `sessions.absolute_lifetime_minutes` now applies to every page behind the `web` group, not only to routes with the session lock.
- A session resumed from the remember-me cookie now starts locked when `sessions.idle_lock_minutes` or `sessions.absolute_lifetime_minutes` is set, so it cannot restart either clock unproved.
- `POST /reset-password` (and the browser form) answered "no user with that address" for an unregistered address and "invalid token" for a registered one. Both now answer "invalid token".
- Passwordless sign-in told a registered address from an unregistered one: only the registered one ran out of code guesses (429), and a locked account answered 429 to a wrong code. Both now share the same guess budget, and the lock is reported only to someone presenting the right code.
- Password sign-in answered faster for an address with no account, or an account with no password, than for a wrong password, because nothing was hashed. It now does the work of one hash in both cases.
- Account lockout told a registered identifier from an unregistered one through its spellings: after locking `ama@…`, `AMA@…` (or an accented spelling on an accent-insensitive database) answered differently. A spelling in another case is now looked up lowercased, and a row matched only through the database collation is not that account.
- An email change left the account's other browsers signed in on every session driver but `database`, where no password hash changes and there are no rows to delete. They are now signed out on their next request.
- A browser signed in to an account with no password stayed signed in after one was set, such as by the address's owner resetting it. It is now signed out.
- With two provider models over one row, the class without `MustVerifyEmail` was still treated as verified or unusable in places: a registrant got no confirmation mail and no verification notice, the API code routes answered 404, and the link routes and the sign-in and reset traits failed with a 500. Each now reads and writes verification through the class that has the contract. Laravel's own `verified` middleware still reads the signed-in class only.
- With several session guards, a session past `sessions.absolute_lifetime_minutes` signed out only the configured guard, so another guard's remember-me cookie signed it straight back in. Every guard signed in to that browser is now signed out.
- Wrong passwords given to change the password, delete the account, start two-factor enrolment or link a provider were not counted, so a stolen token or an unattended browser could guess without limit. They now count toward account lockout.
- A password reset link mailed before the holder changed the password still worked afterwards. Changing the password now ends outstanding links.
- A sign-in waiting for its second factor could still be completed after the password was changed or reset. The challenge now ends with the password it was issued for.
- `sessions.idle_lock_minutes` and `sessions.absolute_lifetime_minutes` did nothing for Passport bearer tokens, which are not Eloquent models. They now lock and expire like Sanctum tokens; an expired one is revoked with its refresh token.
- A registration controller mounted behind a second guard signed the new account in on that guard, so the session became that population's account with the same id, such as an administrator. A registrant is now signed in only on a guard whose provider holds the account.
- A browser waiting for its second factor after a web sign-in could still complete it after the password was changed or reset. The pending sign-in now ends with the password.
- `sessions.max_per_account` deleted an evicted Passport token but left its refresh token usable. The refresh token is now revoked with it.
- Three methods taking a password did not mark it `#[\SensitiveParameter]`, so it could appear in a stack trace where `zend.exception_ignore_args` is off.
- `sessions.max_per_account` could evict the token just issued when another shared its second and the ids were random, as Passport's are.
- `sessions.max_per_account` counted revoked and expired tokens, so leftovers of a logout or a refresh pushed out working ones.

### Removed

- **Breaking:** `registersImplementation()`, named in the 0.7.0 release candidates. Rename the call to
  `registerGuard()`; nothing else changes.

### Fixed

- AuthKit's own tables keep auto-incrementing keys when an application redefines `$table->id()` (a UUID
  primary key, for example); inserting a passkey failed there before.

## [0.6.1] - 2026-12-30

### Security

- Claiming, deleting or changing the credentials of an account through a second class over its row
  (`PassportUser`) now revokes the Sanctum tokens its `User` class issued; they stayed live.
- An unproven address is unproven for every class naming the account. A `PassportUser` without
  `MustVerifyEmail` could register a passkey, enrol a second factor or link a provider on an
  account that had never verified its address.
- Passkeys belong to the account, not to the class that registered them. With two provider models
  over one row (`authkit-oauth`'s `PassportUser` beside `User`), deleting or claiming the account
  through one class left the other's passkeys behind, and each class hid and refused the other's.
  Models over different tables or connections stay separate. See `docs/upgrading.md`.

## [0.6.0] - 2026-12-30

A security release. Several changes are breaking: read `docs/upgrading.md` first.

### Security

- API tokens are held to their abilities or OAuth scopes on every protected route (#134). A token
  configured with no abilities now gets none rather than the wildcard (#139).
- `SanctumTokenIssuer` strips the reserved `two-factor:verified` ability unless issuance completed a
  second factor (#145).
- A core-only install no longer mounts Fortify's root web routes, which signed in without the second
  factor or account lockout (#135).
- A passkey is checked against its owner's model as well as its id: deletion, sign-in and password
  confirmation (#137).
- Password update, the password rule, logout and "sign out other browsers" use the request's guard,
  not the configured one (#136). Logout through a token guard also ends the matching cookie session.
- Browser sessions are listed, deleted and counted per authenticatable population, not by `user_id`
  alone (#142).
- A password change or reset ends the account's other browser sessions on every session guard, and
  never touches another population with the same id (#140).
- Changing the email address needs a recent password confirmation; confirming the change revokes
  tokens and other sessions, and a password change or reset cancels a pending one (#148).
- Flows that must use a credential once refuse on a cache store that cannot lock (#146).
- Wrong two-factor codes count toward account lockout and each challenge has its own attempt cap
  (#138). Entering the password again no longer clears that count.

### Fixed

- The verification mail still has a link to follow on a core-only install: `verification.verify`
  (and, with `fortify.views` on, `verification.notice` and `password.reset`) is registered as a
  GET page when the application has no route of that name.
- A Passport token can record a password confirmation.

### Fixed -- account lockout no longer reveals whether an account exists

- Password sign-in now counts failures for an identifier that resolves no account under a decoy
  lockout in `authkit_account_lockouts`, keyed with an HMAC-SHA256 digest of `app.key`, guard and
  normalised identifier. A known and an unknown identifier cross the same threshold and answer the
  same `AuthResult`, status, body, message and headers, closing the `429` versus `422` enumeration
  oracle. Decoys emit no `AccountLocked`/`AccountUnlocked` event, never authenticate and cannot be
  cleared by a password reset. See `docs/account-lockout.md`.
- **Upgrade note:** `AccountLockoutInterface` gains `retryAfterUnknownIdentifier()` and
  `recordUnknownIdentifierFailure()`; custom implementations must add them and decorators must
  forward them. See `docs/upgrading.md`.

## [0.5.2] - 2026-12-17

### Changed

- `laranail/otp` is now `^0.2 || ^0.3 || ^0.4`. otp 0.4 adds alphanumeric codes of any length and new input looks, none of which touch the `CodeStore` authkit uses; the suite passes on 0.4.0 (841 tests). With this, the AuthKit preset's setup modal gets otp's large boxes on a fresh install.

## [0.5.1] - 2026-12-17

### Changed

- `laranail/otp` is now `^0.2 || ^0.3`. otp 0.3 only adds browser components, so authkit's use of its `CodeStore` is unchanged, and the suite passes on 0.3.0. An application that wants otp's look components (the AuthKit preset does) can now install them next to authkit.

## [0.5.0] - 2026-12-16

### Upgrade notes

- `docs/upgrading.md` gains "One-time passwords run on `laranail/otp`": the Composer repository line, otp's three
  extra tables, what is now registered, and the two behaviour differences. The old "Coming from `laranail/otp`"
  section is marked superseded and kept.
- `docs/installation.md` and the README list otp's repository, and the tables list otp's three.

### Fixed -- a TOTP code could be replayed while Fortify's cache failed

- Fortify's provider wraps its replay-cache read and write in `rescue()`, so when that cache failed it verified
  without recording the step and the same code passed again for the rest of its window. `TwoFactorAuthentication`
  now records each accepted code itself with the atomic `add()` and no `rescue()`, for as long as the provider's
  window, and refuses a code it has already recorded. A cache failure on that write surfaces as an exception on the
  challenge, which reads as unavailable and not as a wrong code. Behaviour with a healthy cache is unchanged.
- `extra.branch-alias` is `0.5.x-dev` (it read `0.3.x-dev` after 0.4.0).

### Fixed -- two-factor values written by Fortify's own actions

- `two_factor_secret` and `two_factor_recovery_codes` written with `encrypt()` (which serialises the string) read
  as a wrong secret and an empty code list, because `decryptString()` returns the serialised text untouched.
  `TwoFactorAuthentication` now unwraps it, so an account enabled through a Fortify action keeps working.

### Changed -- one-time codes run on `laranail/otp`'s store

- `Services\OneTimeCodes` forwards `generate()`, `validate()` and `forget()` to otp's `CodeStore`, over
  `Models\OneTimeCode` (now an `Otp` subclass) in `authkit_one_time_codes` and fed by
  `laranail.authkit.one_time_codes.*`. Public methods, table, settings, error messages and stored hashes are
  unchanged; a row written by 0.4.0 validates.
- A code typed in an alphabet with no lower case is now read case-insensitively, and Crockford `O`, `I`, `L` read
  as `0`, `1`, `1`; an unknown identifier costs one extra decoy query. Both come from otp's store.
- `OneTimeCodeFactory` extends otp's factory; the `OneTimeCode::scopeActive()` override went because the inherited
  one is identical.

### Changed -- depends on `laranail/otp`

- `laranail/otp ^0.2` is now required, with its repository declared, and its service provider boots beside
  authkit's. Nothing is delegated yet: authkit's codes still use `authkit_one_time_codes` and
  `laranail.authkit.one_time_codes`, and every route, response and column is unchanged.
- `tests/Feature/NamingConventionTest.php` no longer asserts that `laranail.otp`, `otp` and the `Otp` alias are
  unbound, because they now come from `laranail/otp`; it still asserts authkit ships no shim file of its own.

## [0.4.0] - 2026-12-15

### Changed -- `laravel/framework` floor raised to 13.46

- `laravel/framework` now requires `^13.46`. Releases from 13.0.0 to 13.45.x are named by security
  advisories published on 2026-11-17, 2026-11-24, 2026-12-02 and 2026-12-09, and Composer's security
  blocking refuses them, so no installation could resolve to them anyway; the constraint now says so.

### Fixed

- `laranail/password` resolves through a VCS repository, as every other `laranail/*`
  dependency here does. It was a `path` repository pointing at `../password`, a sibling
  checkout that exists on one machine: with Packagist excluded for `laranail/*` and no VCS
  entry, CI had no source for the package at all and `composer update` could not satisfy the
  `require-dev` constraint. It resolved locally and nowhere else.

### Changed

- `laranail/password-tools` and `laranail/password-history` are replaced by the single
  `laranail/password`. Both switches (`AUTHKIT_PASSWORD_STRENGTH`, `AUTHKIT_PASSWORD_HISTORY`) and
  authkit's own interfaces are unchanged. `keep` now defaults to 0, so an application relying on
  the old default of 5 must set `laranail.password.policy.keep`; see
  [docs/upgrading.md](docs/upgrading.md#one-password-package-replaces-two).
- Both password rules are resolved from the container rather than constructed, so they read the
  shared `PasswordPolicy` that the package's generators read. `UnusedPassword` is told its subject
  explicitly and refuses rather than passing when it has none.

### Changed -- the base users table carries `two_factor_method`

- The base migration (`database/migrations/base/0001_01_01_000000_create_users_table.php`) now creates
  `two_factor_method` as `string(20)` with a default of `none`, after Fortify's three two-factor
  columns, because the two-factor service reads it on every sign-in. It was documented as "not here",
  and two tests pinned that; both now pin the opposite, and a third asserts the column is a short,
  non-nullable string rather than an enum.
- **Nothing changes for an existing application.** The base migration creates `users` only when it is
  absent, and the two-factor migration still adds the column wherever it is missing, so it keeps
  working on any other `users` table. On a base table it finds all four columns present and changes
  nothing, so a new base installation no longer needs `laranail::authkit-two-factor-migrations` to
  enrol a factor.
- Rolling back the two-factor migration still drops the column, including from a base table; running
  it again adds it back. See `docs/upgrading.md`.

### Added -- refuse a sign-in until the address is proven, opt-in

- `login.require_verified_email` (env `AUTHKIT_LOGIN_REQUIRE_VERIFIED_EMAIL`), **off by default**,
  refuses a sign-in whose account has not verified its address, and
  `login.verification_resend_cooldown_seconds` (default 120) bounds how often that refusal sends
  another verification mail. Off, nothing changes for anybody.
- The refusal is its own state: `AuthStatus::Unconfirmed` and `AuthResult::unconfirmed()`, answered
  `403 email_unconfirmed` with `verification_sent` and `resend_available_in`. Never 401, which a
  client reads as "those credentials were wrong", and never a pass.
- **The refused attempt is the resend.** `POST /email/verification-notification` sits behind an API
  token, which a client refused a sign-in does not have, so naming it in the refusal would be a
  dead end. Rather than mint a token for an account that has not proved its address, the attempt
  sends the mail, keyed and cooled down per account so a correct password cannot be used to make a
  mailbox ring.
- A refused attempt does not spend the login rate limit -- the password was right, and counting it
  would lock the account out of reading its email -- and a wrong password is still answered as a
  failure, so the refusal cannot tell an attacker that an address is registered.
- `Events\AuthenticationFailed` carries the reason `email_unconfirmed`, distinct from
  `invalid_credentials` and `locked`.
- It needs the user model to implement `MustVerifyEmail`, which is what `Support\EmailVerification`
  and the framework's own `verified` middleware read. A model without the contract has no unproven
  addresses, so the setting cannot refuse anybody. `docs/login.md` has the whole of it.
- **Breaking for a subclass that matches `AuthStatus` exhaustively.** A controller that overrides
  `store()` and answers the four statuses itself gets an `UnhandledMatchError` until it handles
  `Unconfirmed` -- at the one place that must decide, which is why the shipped controllers match
  exhaustively rather than defaulting. The shipped
  `AbstractAttemptEmailPasswordLoginController::unconfirmed()` and `unconfirmedResponse()` are the
  hooks to call or override.

### Added -- username change tracking, opt-in

- `usernames.history` (env `AUTHKIT_USERNAMES_HISTORY`), **off by default**, keeps one row per
  released handle in `authkit_username_history`, created by the migration `php artisan migrate`
  already runs. A missing table is reported with the command that creates it, never swallowed.
- `usernames.reserve_days` (default 30) refuses a handle another account released inside that
  window, through `Rules\UsernameNotRecentlyHeld`. The account's own earlier handles are never
  refused. `0` reserves nothing rather than reserving for ever.
- `usernames.change_every_days` (default 0, no wait) is a per-account cooldown, read from
  `username_set_at`. That column is **publish-only** --
  `php artisan vendor:publish --tag=laranail::authkit-username-migrations` -- because it alters the
  application's users table. Without it every change is permitted.
- `Contracts\UsernameHistoryInterface` with `Services\UsernameHistory` behind it,
  `Events\UsernameChanged` (the account and the moment, never a handle), and
  `GET /api/auth/user/username` reporting the current handle, the cooldown and the change
  timestamps -- never the earlier handles.
- `Actions\UpdateUserProfileInformation` accepts `username` beside `name` and `email`, lowercases
  it, writes the history row and the new handle in one transaction, and `Actions\DeleteUser` drops
  the account's rows with everything else it clears.
- The handles are kept **in clear**, unlike password history's hashes, and `docs/usernames.md`
  carries the argument: the question asked of the value is about the handle, not about an account,
  and a digest would answer equality against a guess and nothing more while making the row
  unreadable to whoever must explain a refusal.

### Added -- the base users table carries the name and username columns

- `firstname`, `lastname` (both nullable) and `username` (nullable, unique) join `name` in
  `database/migrations/base/0001_01_01_000000_create_users_table.php`. `name` stays required:
  `Actions\CreateNewUser`, the workbench factory and the suite all write it.

### Added -- the email-confirmation classes, in Auth Kit's own namespace

- `Events\EmailConfirmed` is relayed from the framework's `Illuminate\Auth\Events\Verified`, so one
  event covers Fortify's endpoint and `EmailVerificationRequest::fulfill()` alike. It carries the
  account and the moment, never the address.
- `Notifications\ConfirmEmail` takes the signed verification URL in its constructor, as
  `VerifyEmailChange` does, so it cannot send a link the application's verification route will not
  accept.
- `Traits\AuthenticatesUsers`, `Traits\RegistersUsers` and `Traits\SendsPasswordResetEmails` are
  for a login, registration or forgot-password controller an application wrote itself: refuse a
  sign-in and refuse a reset link while the address is unproven, sending a fresh verification link
  instead. They compose no framework trait --
  `Illuminate\Foundation\Auth\AuthenticatesUsers` and its neighbours shipped with `laravel/ui`
  and are not in Laravel 13 -- and declare what the host must provide as abstract methods.
- They need no confirmation-code column: the proof is the framework's signed URL, bound to the
  account and the address and expiring, which a random column compared with
  `where('confirmation_code', ...)` is not. A refused reset answers exactly as a sent one does, so
  it cannot tell a caller which addresses are registered but unverified.
- `verification.notification` names the notification the framework's verification mail is rendered
  through, defaulting to `Notifications\ConfirmEmail` and applied with
  `VerifyEmail::toMailUsing()`, so the signed URL still comes from the framework. `null` leaves
  Laravel's own wording and **clears** the callback, which is a process-wide static that nothing
  else resets. A class of your own must implement `Contracts\VerificationMailInterface` -- which
  declares the two things this package does to it, and is why it declares a constructor -- and one
  that does not is refused at boot. This key replaces one named `notification` that pointed at
  `beyondcode/laravel-email-confirmation` and was read by nothing.

### Changed -- the token table no longer depends on the driver configured the day you migrated

- `database/migrations/tokens/2026_12_09_000100_create_sanctum_personal_access_tokens_table.php`
  creates `personal_access_tokens` whenever the table is absent, **whatever
  `laranail.authkit.tokens.driver` is set to**. It used to return early for any driver but `sanctum`.
- Why: a migration runs once, and it read that setting at the moment it happened to run, so the
  driver configured that day decided whether the table would ever exist. An application that migrated
  under `passport` and later moved to `sanctum` had no table and no migration left to create one, and
  every token it issued failed. A schema that depends on when a setting was last changed, rather than
  on what the application needs, is the defect.
- The cost of the other direction is one empty table in an application that never issues a Sanctum
  token, and `down()` removes it. The existence check is unchanged, so an application that owns the
  table keeps it untouched.
- `tokens.driver` still chooses the issuer for new tokens and still decides whether the token routes
  are registered. `docs/configuration.md` now says what it does not decide.
- The test asserting the old behaviour ("creates no Sanctum table for another token driver") is
  replaced by one asserting the new, naming the removal and its date, plus a second case holding the
  existence check in place. Both breaks proven red: the gate restored, and the existence check
  dropped so the migration would create unconditionally.

### Changed -- password facts live in laranail/password's state row

- Whether a password was chosen, and the forced-change flag with its reason, are read and written in
  laranail/password's `password_states` row (`$user->passwordState()`) when that package is
  installed, instead of `password_set_at` and `password_change_required_at` on the application's
  users table. Nothing is added to that table. **The package needs 0.2.0 or later**, the first release
  that ships the state row, and its migration must be run: see `docs/upgrading.md`. The development
  constraint is `^0.2.0`.
- **Without the package nothing stores either fact**: `chosen()` answers null, no account reads as
  flagged, and `flag()` throws, saying what to install. The two columns are no longer read (see Removed
  below), so an account recorded or flagged through them reads as neither until it is moved across.
- **Three behaviour differences**, all in an application that has the package installed. A claim now
  clears a forced-change flag the account carried, because it purges the state row with the history and
  then records a password nobody chose. An account whose origin nobody recorded has its replaced
  password remembered when `passwords.history` is on. And deleting an account removes its state row.
- `Support\PasswordStates` finds the store without naming the package where it is absent.
  `ClaimAccount` gains a `ChosenPasswordsInterface` constructor argument, which only matters to code
  that constructs it by hand.
- The doctor check for the column is now a check for the state table when the package is installed.

### Removed -- the password-change migration and its two columns, on the owner's instruction

- `database/migrations/password-change/...add_password_columns_to_users_table.php`, the
  `laranail::authkit-password-change-migrations` publish tag, the `password_change` guard
  consequence, `Services\ChosenPasswords::COLUMN` and `Services\PasswordChangeRequirements::COLUMN`
  and `::MIGRATION_TAG` are gone. `password_set_at` and `password_change_required_at` are no longer
  read or written: laranail/password's state row is the only store, and without that package
  `chosen()` answers null, no account reads as flagged and `flag()` throws. Move what the columns held
  first: docs/upgrading.md has the snippet. The deprecation named 0.5.0 as the earliest removal; this
  lands before it on the owner's instruction, so it is a breaking change for an application that ran
  the migration.

### Changed -- the rollback guard is a listener, and `Support\RollbackGuard` is removed

- The refusal of a destructive `migrate:rollback` is laranail/package-tools' `GuardMigrations`
  listener on `MigrationStarted`, registered by the provider, in place of a call on the first line of
  eight `down()` methods. The migrations carry `#[Destructive(consequence: ...)]` instead, naming what
  is at stake through `laranail/authkit::guard.consequences.*`. **Requires `laranail/package-tools`
  `^0.1.18`.**
- **Nothing you configured changes**: `laranail.authkit.rollback.allowed` and `AUTHKIT_ROLLBACK_ALLOWED`
  are the same switch, and the permitted environments are the same four. They are now also a setting,
  `laranail.authkit.rollback.environments`, kept deliberately narrower than package-tools' own default
  (which adds `ci`, `e2e`, `sandbox`, `scratch`, `ephemeral` and more). The provider fills the list in
  for an application whose older published config replaced the `rollback` block, because Laravel's
  `mergeConfigFrom` is shallow and the guard would otherwise have read none and fallen back to the wider
  list -- silently, which a red test reproduced before the fix.
- **Two behaviour differences, both stricter.** The listener guards by where a migration lives, before
  `down()` runs, so the two-factor upgrade (whose `down()` does nothing) and the token migration when
  Sanctum owns the table are now refused in production as well. And the refusal reads differently:
  it names the migration and the consequence, and is a `MigrationRefused`, which extends
  `RuntimeException`.
- **A migration you published before this release must be republished.** Its `down()` still calls the
  removed class, so a rollback stops at "class not found" in every environment, which refuses it rather
  than allowing it. The listener finds a published copy by `#[Destructive]` alone, which the published
  migrations now carry. See `docs/upgrading.md`.
- Five mutations were proven red: listener never registered, attribute missing, the narrow list lost,
  the nested default not applied, and a migration calling the old guard again. The class is gone, and
  a test fails if it or its name returns to `src`.

### Removed -- `Support\RollbackGuard`

- `Support\RollbackGuard::assertPermitted()`, `::permitted()` and `::DEFAULT_ENVIRONMENTS`, on the
  owner's instruction. It was unreleased: it came in with the guard above and never shipped in a tag, and
  nothing in the family called it (measured 2026-12-12 over the laranail and simtabi packages, with a
  positive control and a negative one). **Action on upgrade**: republish any migration you published
  from an earlier release, as above.

### Added -- a rollback that destroys authentication data asks first

- `Support\RollbackGuard` refuses `php artisan migrate:rollback` of authkit's own migrations outside
  the `local`, `development`, `dev` and `testing` environments. **This is a behaviour change**: a
  rollback that used to run in production now throws, and
  `laranail.authkit.rollback.allowed` (`AUTHKIT_ROLLBACK_ALLOWED`) is the way through.
- Why it exists: `migrate:rollback` is one keystroke from `migrate`, and these `down()` methods drop
  the columns holding every enrolled two-factor secret and recovery code, the tables holding issued
  tokens and passkeys, and -- in the base migrations -- the `users` table itself. Nothing in the
  framework asks whether that is intended, and the schema comes back on the next migrate while the
  rows do not.
- The call is the first line of each `down()`, so nothing is dropped before the refusal, and the
  message names what it refused, the environment it refused in, and the setting that allows it. Seven
  of the eight migrations carry it; the eighth is the two-factor upgrade, whose `down()` does nothing.
- `testing` is on the list because this suite rebuilds its schema on every run, and `local` is where
  a developer rebuilds all day. The switch is read with `config()`, not `env()`: `config:cache` is
  routine on exactly the servers where the guard matters, and `env()` reads null once the
  configuration is cached, which would shut the escape hatch at the worst moment. Both are guarded,
  and four breaks were proven red.
- `tests/Architecture/MigrationStandardTest.php` gained three rules, each proven able to fail: every
  `down()` that destroys something calls the guard (7 of 8, counted); the migration ledger is read
  through the framework rather than a table named in the migration; and no migration imports an enum,
  service, action or model of authkit's own, since a migration is frozen history.

### Changed -- the legacy enum repair is its own migration

- `database/migrations/two-factor-upgrade/2026_12_11_000200_relax_two_factor_method_column_on_users_table.php`
  now holds the repair for a `two_factor_method` column that a release before 0.2.0 created as
  `enum('none','totp')`. The migration that adds the two-factor columns is three lines per column and
  runs on every install; the repair is three driver-specific table rebuilds that only an application
  upgrading from before 0.2.0 needs. Separated, each can be read, published and -- once no supported
  release created that enum -- retired on its own.
- It is loaded by `php artisan migrate` beside the two-factor directory, so an upgrading application
  gets the repair exactly as it did when this was part of that migration, and it finds nothing to
  change on a fresh install. Its publish tag is
  `laranail::authkit-two-factor-upgrade-migrations`.
- Its `down()` does nothing, on purpose: putting the enum back would refuse every row holding a
  method it never allowed. The column belongs to the two-factor migration, whose own `down()` drops
  it.
- **On MySQL and MariaDB that repair copies the whole `users` table** (`ALGORITHM=COPY`, under a
  metadata lock), so run it in a window or through `gh-ost` or `pt-online-schema-change`.
  `docs/installation.md` says so where the tag is named.
- A driver arm can only be exercised by a leg running that driver, and one machine runs one, so the
  dispatch is also asserted from the file: a sqlite leg proves the MySQL and PostgreSQL paths are
  still wired, and that an unsupported driver throws. All three proven red. The behavioural guard
  holds too -- the columns migration must leave a legacy enum in place, and the upgrade must relax it.

### Fixed -- the two-factor migration wrote to the wrong database

- `database/migrations/two-factor/2026_12_10_000000_add_two_factor_authentication_to_users_table.php`
  put every statement through the `Schema` facade, which answers for the **default** connection. On
  an application whose user model lives on a second database, the columns were added to whatever
  table of that name the default connection happened to hold, and the two-factor service then read a
  table without them. Both the table and its connection now come from authkit's user model, as the
  password-change migration already resolved them.
- Its default was the literal `'users'`, which was wrong the same way for a user model on another
  table. It is now that model's own table. **`laranail.authkit.two_factor.table` still wins where it
  is set**, so an application pointing this at a table of its own is unaffected.
- The migration no longer reads `Enums\TwoFactorMethod` for the column default, which is written out
  as `'none'`. A migration is frozen history: a case renamed or removed in that enum must not change
  what an already-run migration does, nor stop it loading. The enum is still the allow-list every
  write goes through.
- Guarded by a test that holds a table of the same name on both connections, so a migration ignoring
  the connection still finds one to alter rather than erroring. Three breaks proven red: ignoring the
  model's connection, defaulting the table to `'users'`, and letting the model override the
  configured table.

### Changed -- the base users table carries Fortify's two-factor columns

- `database/migrations/base/0001_01_01_000000_create_users_table.php` creates `two_factor_secret`,
  `two_factor_recovery_codes` and `two_factor_confirmed_at`, declared exactly as Fortify's own
  migration declares them. An authkit application needs them anyway: `two_factor_secret` is what the
  two-factor service reads on every sign-in, and without them the base table cannot hold a second
  factor. `two_factor_method` stays with the two-factor migration, which now adds that column alone.
- **Do not also run Fortify's published `add_two_factor_columns_to_users_table`.** Fortify publishes
  that file rather than loading it, and it adds the three columns with no existence check, so on a
  database where both run it fails with `duplicate column name: two_factor_secret` and stops the
  whole `migrate` run. Delete it or do not publish it; the columns are identical either way.
  `laranail::authkit.install-base` now names the file when the application has it, and leaves it in
  place -- removing another package's published migration is the application's decision. An
  application whose `users` table already exists is unaffected, since authkit's copy creates nothing
  there.
- The guard reads Fortify's own migration out of `vendor` and compares names and types against the
  base table, so a Fortify release that adds a column or changes a type fails the suite instead of
  leaving the base table short.

### Changed -- the five table migrations are one

- The lockout, one-time-code, passkey, session-state and login-attempt migrations are one file,
  `database/migrations/tables/2026_12_11_000000_create_authkit_tables.php`, loaded by
  `php artisan migrate` as before. Table names, columns, configurable names and connections are
  unchanged, and each table is created only when missing, so an application that ran the five earlier
  files runs this one as a no-op. New tag `laranail::authkit-table-migrations`. The five old tags
  (`authkit-lockout-migrations`, `-passkey-`, `-suspicious-login-`, `-one-time-code-`, `-session-`) are
  **deprecated** and each still publishes the same file; the earliest release that could remove them is
  the next minor. `migrate:rollback` of a batch that recorded one of the five old file names reports it
  missing, and `down()` of the new file drops all five tables.

### Changed -- every migration is safe to run twice

- The lockout, one-time-code, passkey, session-state and login-attempt migrations create their table
  only when it is missing, like the rest. File names are unchanged, so nothing runs again. The
  migration standard is written down in [architecture](docs/architecture.md#migrations) and enforced
  by `tests/Architecture/MigrationStandardTest.php`.

### Added -- a base user and base migrations

- `Models\User`, the account an application extends: Sanctum tokens, passkeys, notifications and a
  hashed password, with `two_factor_secret` and `two_factor_recovery_codes` hidden from arrays and
  JSON. `UserFactory` (`unverified()`, `withPassword()`) builds the subclass it is called on. Its
  default password is generated per process, not the skeleton's `'password'`.
- Publish-only `database/migrations/base`, tag `laranail::authkit-base-migrations`: the skeleton's
  users, cache and jobs migrations under the skeleton's own file names, each table created only when
  absent. `php artisan laranail::authkit.install-base` lists the application's migrations that create
  only those tables, asks before moving them to `database/migrations/_replaced-by-authkit`, then
  publishes. `--dry-run` changes nothing. What happens to those files is `laranail.authkit.base_migrations.existing`
  (`AUTHKIT_BASE_MIGRATIONS_EXISTING`, or `--existing=` for one run): `move` (default), `delete` or `keep`.
  No table or row is touched. See
  [base user and base migrations](docs/base-user.md).

### Changed -- one password-change migration

- The two publish-only migrations in `database/migrations/password-change` (`password_change_required_at`
  from 0.2.1, `password_set_at` from 0.3.0) are one, `add_password_columns_to_users_table`. It adds
  each column only when absent, so an application that already published and ran the two earlier
  files runs this one as a no-op. The publish tag is unchanged.
- The two files in `database/migrations/two-factor` (the 0.1.0 create migration and 0.2.0's relax
  migration) are one, `2026_12_10_000000_add_two_factor_authentication_to_users_table`. It adds each
  missing column and relaxes a legacy `two_factor_method` enum, and is a no-op on an application that
  has done both. The publish tag is unchanged. Two consequences: `php artisan migrate` on an
  application that auto-loads these migrations runs the new name once, as a no-op; and
  `migrate:rollback` of a batch that recorded either old name now fails with "Migration not found",
  because the file is gone. Its `down()` removes the columns as the create migration's did; the
  relax migration's `down()`, which restored the two-value enum, is not carried over.

## [0.3.0] - 2026-12-10

### Added -- one registration policy, and disabled accounts

- `Contracts\RegistrationPolicyInterface::allows(RegistrationPath $path, ?string $email)`, asked by
  every path that creates an account: `CreateNewUser` (the form and `POST /register`) asks for
  `RegistrationPath::Password`, and authkit-social-login asks for `RegistrationPath::Provider`. The
  default, `Services\RegistrationPolicy`, reads `registration.enabled` (default `true`) and
  `registration.providers` (default `null`, following `enabled`). A refused registration answers
  `403` with `registration_closed`. See [registration](docs/registration.md#who-may-register).
- `Contracts\AccountStatusInterface::canSignIn()`, asked where every credential is minted:
  `IssueTokenForUser`, `LoginUser` and Fortify's sign-in step. The default, `Services\AccountStatus`,
  reads the user attribute named in `accounts.disabled_attribute` (default `null`: nobody is
  disabled). The new `laranail-authkit-active` middleware refuses tokens and sessions an account
  held before it was disabled, without revoking them; `AuthKit::accountMiddleware()` and every
  authenticated API route except sign-out and the session lock carry it. See
  [disabled accounts](docs/disabled-accounts.md).

### Added -- confirm with an emailed code

- An account with no password of its own confirms with an emailed code instead:
  `POST /user/confirm-password/code` sends one, and `POST /user/confirm-password` accepts `code` as
  well as `password`. Both record the same confirmation, so every route behind
  `laranail-authkit-password-confirmed` accepts either. New `OneTimeCodePurpose::PasswordConfirmation`,
  and `PasswordConfirmationsInterface::confirmWithCode()`. A wrong code counts against the code
  budget, never the account lockout.

### Added -- verify an address with a code

- `POST /email/verification-code` emails a code to the address being verified, and
  `POST /email/verify/code` verifies with it, beside the signed link. New
  `OneTimeCodePurpose::EmailVerification`. It verifies and does not claim: the person entering it is
  signed in to the account. `SendTwoFactorCode::execute()` takes an optional destination, so the
  code reaches the address being verified whatever the two-factor email attribute is. See
  [email verification](docs/email-verification.md#verify-with-a-code).

### Added -- whether a password was chosen

- `password_set_at`, in the password-change migrations (publish-only, the same tag), records when
  the holder chose a password: registration, a reset and a change record it, and a claim clears it.
  `Contracts\ChosenPasswordsInterface::chosen()` answers `true`, `false`, or `null` while the column
  is absent. authkit-social-login reads it before unlinking a last provider. See
  [passwords](docs/passwords.md#whether-a-password-was-chosen).

### Added -- unlock with a code, and an account's own idle lock

- A locked token or session unlocks with an emailed code as well as the password:
  `POST /user/unlock/code` sends one from the lock routes a locked client can reach, and
  `POST /user/unlock` accepts `code`. `SessionStatesInterface::unlockWithCode()` and
  `PasswordConfirmationsInterface::checkCode()` are new.
- `sessions.idle_lock_attribute` names a user attribute holding the account's own idle lock in
  minutes; the shorter of it and `sessions.idle_lock_minutes` applies. See
  [sessions](docs/sessions.md#an-accounts-own-idle-lock).

### Changed -- a code may be typed with spaces or hyphens

- A one-time code and an authenticator code are accepted as `123 456` or `123-456`: whitespace and
  hyphens are removed before the check, unless the configured `one_time_codes.characters` uses them.
  `OneTimeCodes::validationRules()` now returns a pattern counting the code's own characters and a
  `max` twice the length, and the TOTP rules from `codeRulesFor()` are `min:6|max:12` with the same
  kind of pattern. The API challenge and sign-in-by-code edges accept printable ASCII with spaces.
  Code that compared those rule lists exactly needs the new values.

### Added -- what a registration asks for

- `AuthKit::passwordRequirements()` describes the active password policy (minimum and maximum
  length, the breach check, any composition rules), read from the settings `passwordRules()`
  validates against, so a form can show it. See [passwords](docs/passwords.md#showing-the-rules).
- `registration.require_name` (`AUTHKIT_REGISTRATION_REQUIRE_NAME`) and
  `registration.confirm_password` (`AUTHKIT_REGISTRATION_CONFIRM_PASSWORD`), both on by default,
  make the name and the password confirmation optional on the registration form and
  `POST /register`. See [registration](docs/registration.md#what-the-form-asks-for).

### Added -- sign out one device

- `DELETE /user/sessions` signs out the browser sessions named by their handles, behind a fresh
  password confirmation, and cycles the remember token so a signed-out browser cannot come back
  through its cookie. `GET /user/sessions` lists a `handle` for each session, an HMAC of its id,
  and still never the id. `BrowserSessionsInterface::deleteFor()` is new. See
  [browser sessions](docs/browser-sessions.md#signing-one-device-out).

### Added -- refuse a password used before, and score strength

- `passwords.history` (`AUTHKIT_PASSWORD_HISTORY`, default off) refuses a new password that matches
  the account's current one or one it remembered, at a change and at a reset, and remembers each
  password a change or a reset replaces, through the suggested laranail/password. The hash
  is remembered in the transaction that writes the new password; a password nobody chose (a
  provider's or a claim's) is not remembered; a candidate is checked in both Unicode forms; and a
  history that cannot be read refuses the change. Deleting or claiming an account forgets it. See
  [passwords](docs/passwords.md#refusing-a-password-used-before).
- `GET /api/auth/user/password` answers `chosen`, `change_required` and, with history on, `changes`:
  when the password changed, newest first, never a hash. The times need laranail/password
  0.1.1 or later, whose store implements `PasswordHistoryTimeline`.
- `passwords.strength` (`AUTHKIT_PASSWORD_STRENGTH`, default off) adds the suggested
  laranail/password' zxcvbn score to the password rules, against the form's email, name and
  login fields. `AuthKit::passwordRequirements()` reports it as `scores_strength`.
- `Contracts\PasswordHistoryInterface`, bound to `Services\PasswordHistory`, and
  `Rules\PasswordNotReused`.

### Changed

- `IssueTokenForUser`, `LoginUser`, `CreateNewUser` and `Actions\Fortify\AttemptToAuthenticate`
  each take one more constructor collaborator, last. See [upgrading](docs/upgrading.md).
- `UpdateUserPassword`, `ResetUserPassword`, `DeleteUser` and `ClaimAccount` take
  `PasswordHistoryInterface`, last, and write the new password in a transaction on the user's
  connection. A subclass that calls the parent constructor passes it.
- `AuthKit::passwordRequirements()` gains `scores_strength`.
- `PasswordConfirmationsInterface` gains `confirmWithCode()` and `checkCode()`, and
  `SessionStatesInterface` gains `unlockWithCode()`, `BrowserSessionsInterface` gains
  `deleteFor()`, and `Services\PasswordConfirmations`
  takes the code store, its identity and its limits, last. An application's own implementation of
  the interface adds the method.

## [0.2.2] - 2026-12-10

### Security -- pre-registered accounts are claimed by their address's owner

- Someone could register an account in another person's address, never verify it, and keep a way in
  once that person arrived: a passkey or a second factor survived a password reset, and an emailed
  sign-in code did not remove them either. The first proof of an unverified account's mailbox now
  claims it. `Actions\ClaimAccount` (behind `Contracts\ClaimAccountInterface`) replaces the
  password, revokes every issued token, ends every session, deletes passkeys, the second factor,
  a pending email change, outstanding codes and the retained sign-in history, marks the address
  verified and dispatches `Verified`. A password reset and a sign-in by emailed code call it.
- New event `AccountClaimed` (`userType`, `userId`, `proof`), dispatched synchronously inside the
  claim so a package removes what it stores; authkit-social-login removes linked identities there.
- An unverified account can no longer gain a way in: two-factor enrolment and passkey registration
  answer `403`, and `IdentityLinking::issueIntent()` refuses with the new
  `IdentityLinkFailure::EmailUnverified`. The `Passkey` model enforces this for every path.
- Both rules apply only to a user model that implements `MustVerifyEmail`, the signal Laravel's
  `verified` middleware reads. A model without it behaves as before.
- `SecurityChange` gains `IDENTITY_LINKED` and `IDENTITY_UNLINKED`, with their notice lines, for
  authkit-social-login to send through `SecurityNoticesInterface`.

See [pre-registered accounts](docs/pre-registered-accounts.md).

### Added -- a challenge any first factor can start

- `Actions\StartTwoFactorChallenge` issues the token API's two-factor challenge and returns the
  `202 mfa_required` body, for a first factor that is not a password: authkit-social-login's
  provider sign-in uses it. A test holds its body equal to `Api\LoginController`'s, which still
  builds the same steps inline.
- `AuthKit::TWO_FACTOR_PENDING` names the session key a browser sign-in owing its second factor is
  stored under, so the packages that write it and the preset page that reads it agree.

## [0.2.1] - 2026-12-10

### Added -- Unicode normalisation of passwords (opt-in)

- `passwords.normalize_unicode` (`AUTHKIT_PASSWORD_NORMALIZE_UNICODE`, off by default) hashes every
  password authkit sets in Unicode NFKC form, and checks every password authkit verifies in that form
  first and as received second, so the same password typed on two keyboards is one password
  (NIST SP 800-63B-4 3.1.1.2). A hash written before the switch still verifies and is rewritten from
  the normalised form during that account's next successful sign-in, through the guard's user
  provider, with no `PasswordUpdated` event and no session or token ended. Off, every path hashes and
  checks exactly as before. The global `hash` driver is not touched.
- It needs the intl extension, now in `suggest`: with the option on and the extension missing,
  hashing or checking a password throws and `laranail::authkit.doctor` fails, rather than hashing
  through the polyfill.
- `PasswordNormalizerInterface`, bound to `Services\PasswordNormalizer`, is the one place the form is
  decided; decorate it like any other seam. `Rules\CurrentPassword` replaces `current_password:<guard>`
  only while the option is on, and `UpdatePasswordRequest::rulesFor()` gains two optional arguments
  to pass it.
- authkit binds its own subclasses of Fortify's `AttemptToAuthenticate` and `ConfirmPassword`, so
  Fortify's `POST /login` and browser password confirmation follow the option too. Each defers to
  Fortify's class while the option is off, and always when the application set Fortify's
  `authenticateUsing()` or `confirmPasswordsUsing()` callback.
- Constructors gain a `PasswordNormalizerInterface` argument: `AttemptEmailPasswordLogin`,
  `UpdateUserPassword`, `ResetUserPassword`, `DeleteUser`, `LogoutOtherBrowserSessions`,
  `Services\PasswordConfirmations`, `Services\IdentityLinking` and `Services\UserProvisioningService`.
  The container supplies it; only code that constructs these classes by hand needs to pass it.

### Added -- forcing a password change on evidence of compromise (opt-in)

- A nullable `password_change_required_at` column on the user model's table, from a publish-only
  migration, `laranail::authkit-password-change-migrations`: `php artisan migrate` does not run it
  until it is published. Every read tolerates the column being absent.
- `PasswordChangeRequirementsInterface` (`Services\PasswordChangeRequirements`) flags, clears and
  reads the flag. Flagging fires the new `PasswordChangeRequired` event (`userType`, `userId`,
  `reason`), once per flag.
- `php artisan laranail::authkit.require-password-change {user} {reason}` flags an account by numeric
  id or by any login column.
- The `laranail-authkit-password-change` middleware holds a flagged account to the routes named
  `logout`, `password.*`, `user-password.*` and `user-confirm-password.*`: a JSON request gets `403`
  with the reason `password_change_required`, a browser is redirected to `user-password.edit` when
  the application has it, otherwise `403`.
- A password update or reset lifts the flag.
- `passwords.require_change_when_breached` (`AUTHKIT_PASSWORD_REQUIRE_CHANGE_WHEN_BREACHED`, off by
  default) flags an account with reason `breached` when a password that just signed in is in Have I
  Been Pwned, while `passwords.check_breached` is on. An unreachable service flags no one.
- `AttemptEmailPasswordLogin`, `UpdateUserPassword` and `ResetUserPassword` also gain a
  `PasswordChangeRequirementsInterface` constructor argument, supplied by the container.

### Changed

- The upgrade notes moved from `UPGRADING.md` to `docs/upgrading.md`, beside the rest of the
  documentation and under the name the AuthKit family uses (`authkit-oauth` and
  `authkit-social-login` already keep theirs there). `UPGRADING.md` stays as a pointer, so existing
  links keep working.

## [0.2.0] - 2026-12-10

### Added -- the server-database legs run locally

- `compose.yml` starts MySQL 8.4, MariaDB 11.4 and PostgreSQL 17 on ports 33306, 33307 and 55432,
  the servers CI's database matrix runs, so those legs can be run before a push.
  `docker compose up -d --wait` does nothing when they are already up, where a repeated
  `docker run --name` fails on the name. `TestDatabaseMatrixTest` fails when the file and CI's
  matrix name different images. The file is export-ignored and does not ship. `docs/testing.md`
  has the commands.

### Added -- policy settings from the database

- The lockout threshold, every API throttle's budget, the three session times and the password
  lengths and breach check are read per request through `AuthKitSettingsInterface`: the config
  file's value, unless the settings store holds one, which is clamped to NIST's bounds where NIST
  sets one (no more than 100 attempts, at least 15 characters alone and 8 beside a second factor,
  at least 64 accepted). A stored value cannot turn a setting off. `two_factor.required` and every
  route-shaping key stay config-only.
- `settings.store` (`AUTHKIT_SETTINGS_STORE`) is `config` by default or `laranail-settings`, which
  reads `authkit.<key>` from laranail/settings (suggested, not required). Bind
  `SettingsStoreInterface` to read your own table. A store that cannot be read falls back to the
  config file and is reported; the doctor command checks it.
- `PolicySettingChanged` announces a saved or removed policy key in laranail/settings, for an
  audit log. `AccountLockout` and `SessionStates` gain an `AuthKitSettingsInterface` constructor
  parameter; both are resolved from the container.

### Added -- session lock, absolute lifetime and a cap per account

- A signed-in token or browser session can lock without signing out: after
  `sessions.idle_lock_minutes` without a request (`AUTHKIT_SESSIONS_IDLE_LOCK_MINUTES`), or on
  `POST /user/lock`. Routes behind the new `laranail-authkit-unlocked` middleware then answer `423
  session_locked` until `POST /user/unlock` is sent the password; a wrong one counts toward account
  lockout. `GET /user/lock` reports the state. Every token-authenticated API route carries the
  middleware except `GET /user`, logout and the lock routes, held by
  `UnlockedMiddlewareCoverageTest`.
- `sessions.absolute_lifetime_minutes` ends a token or session that long after sign-in (`401
  session_expired`); a browser is signed out through its guard, so remember-me cannot restart it.
- `sessions.max_per_account` revokes the least recently used tokens beyond the cap (`TokensRevoked`
  scope `evicted`), and with the `database` session driver the oldest browsers too.
- All three are off until set. State lives in `authkit_session_states`, created by `migrate`
  (publish tag `laranail::authkit-session-migrations`), holding digests only; clearing the cache
  unlocks nothing. Events `SessionLocked` and `SessionUnlocked`; seam `SessionStatesInterface`;
  limiter `laranail-authkit-session-lock`. The doctor command checks the table.
- A browser's state starts afresh at every sign-in, so its lifetime counts from sign-in and no lock
  carries over to another account in the same browser. `Models\SessionState` is `MassPrunable`
  for `model:prune`; a pruned row comes back as locked as it was, because a new row counts from
  the credential's issue or sign-in.
- `BrowserSessionsInterface` gains `deleteOldestFor()`. An application implementing that interface
  itself adds the method.

### Added -- `laranail::authkit.doctor`, and a guard on the API's documentation

- `php artisan laranail::authkit.doctor` checks the application key, the user model (Sanctum tokens,
  passkeys), and every table and two-factor column an enabled feature uses, and exits `1` on
  anything missing. It warns about a session driver, mailer or cache store that quietly does less.
- Every API route is now named in `docs/`, and every endpoint the docs name exists, both checked by
  `ApiRouteDocumentationTest`. It found `POST /passwordless/start` and `/verify`, which no page listed
  as endpoints; `api-routes.md` now does.

### Added -- passkeys over the token API

- `POST /passkeys/login/options` and `POST /passkeys/login` sign a token client in with a passkey,
  and `GET`/`POST /user/passkeys`, `POST /user/passkeys/options`, `PATCH` and `DELETE
  /user/passkeys/{id}` manage the account's passkeys. Registering and removing need a fresh password
  confirmation. Registered when `passkeys` is among the features.
- A token client has no session to hold a ceremony's options, so they are kept in the cache under a
  single-use `ceremony_token`; a registration's is bound to the account that began it.
  `PasskeyCeremoniesInterface` is the seam.
- The token a passkey sign-in returns carries `two-factor:verified`: the options require user
  verification, which makes a passkey multi-factor on its own (NIST SP 800-63B-4, AAL2).
- Two named limiters, `laranail-authkit-passkey-login` and `-passkey-management`, budgeted under
  `throttles.*`.
- BREAKING for an application on Fortify 1.38 to 1.42: `laravel/passkeys` is a direct requirement,
  `^0.3`, and the Fortify floor rises to `^1.43`, the first release that accepts it. The API relies
  on 0.3 turning a failed assertion into a validation error; on 0.2 an assertion signed by another
  key escaped as a 500, and 0.2.0 has no `WebAuthn::toBrowserArray()` at all.

### Added -- account, token, session and password-confirmation endpoints

- `GET /user` returns the signed-in account through the user presenter.
- `GET`/`POST /user/confirm-password` record a password confirmation against the token that sent
  it (or the browser session), fresh for `password_confirmation.timeout_seconds`
  (`AUTHKIT_PASSWORD_CONFIRMATION_TIMEOUT_SECONDS`, three hours). The new
  `laranail-authkit-password-confirmed` middleware answers `423` once it has lapsed. A wrong
  password counts toward account lockout. `PasswordConfirmationsInterface` is the seam.
- `GET /user/tokens`, `DELETE /user/tokens/{token}` and `DELETE /user/tokens/others` (the last
  behind a fresh confirmation) manage the account's Sanctum tokens; registered with the Sanctum
  driver only.
- `GET /user/sessions` and `DELETE /user/sessions/others` (current password) list and sign out the
  account's browser sessions for a token client. The listing never includes a session id.
- Three named limiters: `laranail-authkit-password-confirmation`, `-token-management` and
  `-session-management`, budgeted under `throttles.*`.
- `DELETE /user` with account deletion turned off now answers `405`, not `404`, because `GET /user`
  shares its path.

### Security -- API responses no longer carry the encrypted two-factor secret

- **`data.user` went out with `two_factor_secret` and `two_factor_recovery_codes`** whenever the
  application's user model did not list them in `$hidden`: Fortify's `TwoFactorAuthenticatable`
  adds the columns without hiding them. Measured against the workbench model, a completed
  two-factor challenge returned the 256-character ciphertext of the TOTP seed and of the recovery
  codes. They are encrypted with `APP_KEY`, so a captured or logged response plus a later key leak
  gives both up.
- Every endpoint now builds `data.user` through the new `Contracts\UserPresenterInterface`. The
  shipped presenter sends the model's `toArray()` without `password`, `remember_token` and the two
  two-factor columns, whatever `$hidden` says. The abstract login and registration controllers use
  it too, so the preset's JSON login is covered. Bind your own presenter to change the shape.
- If a client read either attribute from a response, it no longer can; nothing in this family did.

### Added -- every service can be decorated or replaced

- **Eleven interfaces in `Contracts\`**, one per service: `AccountLockoutInterface`,
  `BrowserSessionsInterface`, `EmailChangeInterface`, `LoginRiskAssessorInterface`,
  `OneTimeCodeLimitsInterface`, `OneTimeCodesInterface`, `SecurityNoticesInterface`,
  `TurnstileInterface`, `TwoFactorAuthenticationInterface`, `TwoFactorChallengesInterface` and
  `UserValidationInterface`. Each is bound to the shipped class, which implements it and stays
  `final`, and every controller, action, listener and service in the package now asks for the
  interface. An application wraps one with `$app->extend()` and the package's own calls go through
  the wrapper. See `docs/extending.md`.
- `AccountLockoutInterface::UNTIL_RESET` holds the until-reset marker; `AccountLockout::UNTIL_RESET`
  still resolves to the same value through the interface.

### Changed -- BREAKING: every API throttle is a named, configurable limiter

- **Each throttled endpoint names a limiter of its own**, `laranail-authkit-<endpoint>`, budgeted in
  the new `laranail.authkit.throttles` block (`max_attempts`, `decay_minutes`) with the previous
  numbers as defaults. They were positional `throttle:10,1,…` and `throttle:6,1,…` literals in
  `routes/api.php` that no setting could change. An application can also replace any limiter by
  registering its name from its own provider.
- **The three existing limiters are vendor-scoped**: `authkit-two-factor-challenge`,
  `authkit-passwordless` and `authkit-one-time-code-send` are now `laranail-authkit-…`, since the
  limiter registry is a flat map other packages write to. The old names stay registered and are
  deprecated; an application that replaced one under its old name keeps its replacement.

### Changed -- BREAKING: `php artisan migrate` creates every table

- **The package hands the migrator its own migrations**, so a plain `php artisan migrate` creates
  the lockout, one-time-code, passkey and login-attempt tables and the two-factor columns on
  `users`, with nothing published first. It also creates Sanctum's `personal_access_tokens` with
  Sanctum's own columns when the application has none, and leaves an existing one alone in both
  directions. A published copy keeps the shipped file name, so nothing runs twice.
  `AUTHKIT_RUN_MIGRATIONS=false` (`laranail.authkit.run_migrations`) hands the migrator nothing,
  for an application that runs its own copies. Breaking because an application that never published
  a feature's migration gets its table, or the two-factor columns, on its next `migrate`.

### Security

- **Passkey dependencies below their fixed versions are refused** (AKR-AK-003). `composer.json`
  conflicts with `web-auth/webauthn-lib <5.3.18` (an x5c sent as a CBOR map bypassed attestation
  chain validation), `spomky-labs/pki-framework <1.6.4` (twelve advisories, most a few kilobytes of
  input costing seconds or unbounded work) and `spomky-labs/cbor-php <3.4.3` (memory exhaustion in
  `decode()`). Passkey registration parses attestation a client supplies, so these were reachable
  without authentication. The package ships no lockfile, so a conflict is the one control that
  reaches an application whose own lock still pins them.

### Added

- **Security notices, on by default** (AKR-AK-009). The account's holder is emailed when the
  password is changed or reset, a second factor is turned on or off, recovery codes are regenerated
  or one is spent, or a passkey is added or removed; an email change is reported to the **previous**
  address. NIST SP 800-63B-4 asks for these on binding, removal and recovery. A notice names the
  change only, and a failing mail transport is reported without undoing the change.
  `AUTHKIT_SECURITY_NOTICES_ENABLED=false` turns them off.
- **`docs/standards.md`** maps the defaults to NIST SP 800-63B-4 and OWASP ASVS 5.0 item by item,
  names the departures (email as an opt-in second factor, no Unicode normalisation, the breach
  check failing open) and the settings for AAL2.
- **`RecoveryCodeUsed` event**, carrying `remaining`, dispatched when a recovery code is spent.

### Changed -- BREAKING: account lockout is on by default

- **Account lockout ships on, at 100 consecutive failures per account**, the ceiling NIST SP
  800-63B-4 sets; it was off, at 5. It needs its own table, so publish
  `laranail::authkit-lockout-migrations` and migrate before upgrading, or set
  `AUTHKIT_LOCKOUT_ENABLED=false`. Sign-in fails closed without the table, as it already did for any
  database failure, and the error now names the table, the tag and the switch instead of surfacing
  a bare "no such table". That holds on PostgreSQL inside a caller's transaction too, where a failed
  statement aborts the transaction: the lockout's queries run in a savepoint there, so the table
  check can still run. Session state does the same.
- **A lock lasts until the password is reset or changed**, as NIST SP 800-63B-4 section 3.2.2
  requires; it lasted 15 minutes and restarted the count. `ResetUserPassword` and
  `UpdateUserPassword` lift it (`AccountUnlocked` reasons `password_reset` and `password_changed`),
  and a lock keeps the terms it was made under when the settings change. `duration_minutes` is now
  `null` by default; a number restores the timed lock as an opt-in departure. A lock with no expiry
  answers `data.retry_after: null` and no `Retry-After`, `retryAfter()` returns
  `AccountLockout::UNTIL_RESET`, and `AccountLockout::clear()` takes an optional `$reason`. Both
  password actions' constructors gain `AccountLockout`.

### Changed -- BREAKING: new passwords follow NIST SP 800-63B-4

- **PHP 8.5 `#[\NoDiscard]`** on the results a caller must act on: `AttemptEmailPasswordLogin::execute()`,
  `CompletePasswordlessLogin::execute()`, `OneTimeCodes::validate()`, `Turnstile::validate()`, and
  `TwoFactorAuthentication`'s `verifyChallenge()`, `verifyStepUp()`, `verify()` and `confirm()`. Ignoring
  one of these lets a request through as if it passed, so PHP now warns, and Laravel turns the warning
  into an exception. Code that means to discard one, such as a test burning attempts, casts the call
  to `(void)`. No caller in `src/` of any authkit package discarded one.

- **A password policy by default** (AKR-AK-004). Registration, reset and change validated against
  `Password::default()` -- 8 characters, nothing else -- unless the application set one. They now
  apply `docs/passwords.md`: 15 characters at least (8 once `two_factor.required` is on), 64 at most,
  no composition rules, and refusal of the bundled common-password list, repetition, the account's
  own details, breached passwords (Have I Been Pwned's range API, failing open), and anything bcrypt
  would silently truncate. `AUTHKIT_PASSWORD_POLICY=application` restores the application's own
  `Password::defaults()`. New: `Support\PasswordPolicy`, `Rules\NotCommonPassword`,
  `Rules\PasswordFitsHasher`, `AuthKit::passwordRules()`, and the `passwords` config block.
- **A password reset signs every other browser out** (AKR-AK-005), as a change already did. A reset
  is how someone takes an account back, so a session surviving it is the intruder's.
  `ResetUserPassword`'s constructor gains `BrowserSessionService` and the config repository.
  `AUTHKIT_PASSWORD_RESET_ENDS_SESSIONS=false` keeps the old behaviour.
- **`two_factor.required`**, off by default (AKR-AK-008): every account must hold a second factor
  (NIST AAL2). It turns two-factor on, guards the package's account routes with the two-factor
  middleware through the new `AuthKit::accountMiddleware()`, and lowers the password minimum to 8.
  The middleware's JSON 403 now carries a `status` (`two_factor_enrolment_required` or
  `mfa_required`) beside its message; a browser still gets the framework's 403.

### Changed -- BREAKING for a PHP 8.4 consumer

- **PHP `^8.5`**, from `^8.4.1 || ^8.5`. **Breaking for a PHP 8.4 consumer**, who stays on the
  previous release. CI gates on 8.5 and runs 8.6 as an informational leg, because Laravel 13 lists
  PHP 8.3 to 8.5 only.

### Changed -- BREAKING for a subclass that does not override `store()`

- `failedResponse()` and `throttledResponse()` move from `Api\LoginController` to
  `AbstractAttemptEmailPasswordLoginController`, beside `lockedResponse()`. Same names, same
  visibility and same bodies, so an override written against the child still works -- the child had
  been carrying a copy of shapes the parent also built inline.

- `Api\LoginController`'s `passed()`, `failed()` and `throttled()` dispatch seams now forward to the
  live handlers, so they answer the same envelope as the shipped routes. They are unreachable
  through those routes, which is why they had drifted: `failed()` answered a top-level `message`
  where the live path answers `data.message`, and `throttled()` answered a top-level
  `retry_after_seconds` plus a `message` the live path never sent. **Callers of the package's own
  routes see no change.** A consumer subclass that inherits the parent's dispatch does, and
  UPGRADING.md gives the before and after and the two `protected` methods to override to keep an
  old shape. The dropped throttled `message` is the one piece of information that goes.

### Added

- `failedResponse()` and `throttledResponse()` on `Api\LoginController`: one source per envelope,
  read by both `store()` and the dispatch seam, so the two cannot answer different shapes again.
- `tests/Feature/LoginEnvelopeTest.php` asserts the seam and the live route agree, rather than
  asserting one fixed body, so the property is pinned and not just today's shape.

- `tests/Architecture/BaselineAdmissibilityTest.php` refuses twelve PHPStan identifiers in
  `phpstan-baseline.neon` -- the ones meaning the code cannot work as written rather than that a
  type is imprecise -- so regenerating the baseline can no longer absorb a real defect.
- `tests/Feature/ApiLoginDispatchTest.php` covers the parent's dispatch seam, which no test reached.

- `TwoFactorAuthentication::methodFor()`, one home for reading the `two_factor_method` column, which
  three classes each unwrapped themselves.
- `AuthResult::authenticated()`, the user of a passed result, refusing on any other.

- Larastan at level 8 over `src/` and `database/`, with `composer analyse`, a `Static analysis`
  workflow and `phpstan-baseline.neon`. The baseline ratchets and CI refuses a grown one.

- One-time codes: an identifier-keyed store of expiring codes with a bounded attempt budget,
  moved here from `laranail/otp`, which is withdrawn. A code is stored as HMAC-SHA256 of the
  identifier and the code keyed with `app.key`, is consumed by a single conditional delete so two
  concurrent requests cannot both succeed with it, and is deleted once `max_attempts` wrong
  guesses have been reserved against it. `Services\OneTimeCodes` is autowired and reads every
  setting at call time; the `laranail/otp` version bound five constructor scalars as a singleton,
  so a setting changed afterwards was ignored. Publish the table with
  `--tag=laranail::authkit-one-time-code-migrations`.

  Nothing issues a code yet: this is the primitive, with no delivery channel and no caller in the
  core. See [one-time codes](docs/one-time-codes.md), and `UPGRADING.md` for the name mapping.

  The four settings under `laranail.authkit.one_time_codes` are deliberately **not** cast, which
  is the one departure from the shipped config's style: the service validates them, and a cast
  would coerce `AUTHKIT_ONE_TIME_CODES_LENGTH=8abc` to `8` and make that check decorative. That
  validation is also lazy -- an invalid value is reported by the first call that needs it, not at
  construction.
- Opt-in suspicious login detection: each successful sign-in is scored against the account's own
  history by a configurable set of checks, dispatching `SuspiciousLoginDetected` and optionally
  emailing the account holder once the score reaches the threshold. Three checks ship — a new
  address, a new client, and a success following a burst of failures.

  The address and the client string are retained **only** as SHA-256 digests keyed on `app.key`.
  Every check needs equality and nothing more, which a keyed digest preserves, so keeping the
  originals would add disclosure without adding a capability. There is deliberately **no**
  geolocation or address-reputation driver, so no sign-in discloses a user's address to a third
  party and the sign-in path makes no network call. Failed attempts are counted only: the
  framework's `Failed` event carries the submitted credentials and none of that payload is read.
- `laranail-authkit-can` middleware, for authorizing an ability against a *named* guard.
  Laravel's own `can:` remains the supported idiom and is neither wrapped nor replaced; this
  exists only for the case it cannot express. `can:` asks the Gate, the Gate reads the **default**
  guard, and `auth:<guard>` is what makes that the right user — `Authenticate::authenticate()`
  ends `return $this->auth->shouldUse($guard)`. Without that pairing the ability is silently
  evaluated against whichever user the default guard resolves. `AuthorizeForGuardTest` runs the
  same gate, user and route stack through both middlewares and asserts the difference.
- `LoginRiskAssessor::prune()` and retention through `suspicious_login.retain_days`, plus removal
  of an account's retained attempts inside the account-deletion transaction.

### Changed

- `AuthKitServiceProvider` resolves `config`, `events` and `auth` through contract-typed `make()`
  calls instead of array access on the application contract, which declares no `ArrayAccess`.
- Array shapes are declared across `src/`, including the intersection type the three Fortify
  actions actually require. The PHPStan baseline is down from 83 entries to 14.

- Enrolment and challenge for a delivered code: `TwoFactorAuthentication::beginChannel()` and
  `sendCode()`, `POST /user/two-factor` taking an optional `method` (absent still means TOTP, so an
  existing client is unchanged), and `POST /user/two-factor/code` to resend. `confirm()` now proves
  the enrolment per method -- a TOTP secret, or a code for the enrolment purpose -- and keeps the
  method being enrolled rather than overwriting it with `totp`.
- `Services\OneTimeCodeLimits`: a per-account send cooldown, a rolling-24-hour send cap, and a
  per-account verification budget. The last is the mitigation for a bypass rather than extra
  caution: issuing a code deletes the previous row and resets its `attempts`, so a resend handed out
  a fresh budget of guesses without limit, and the route throttle is per-address and does not bound
  it. A configured cooldown of `0` still leaves a one-second floor.

- Sign in with a one-time code, opt-in and off by default: `POST /passwordless/start` and
  `POST /passwordless/verify`, behind `AuthKit::passwordlessEnabled()`, with
  `Contracts\StartPasswordlessLoginInterface` and `Contracts\CompletePasswordlessLoginInterface`
  bound to `Actions\StartPasswordlessLogin` and `Actions\CompletePasswordlessLogin`. Two events,
  `PasswordlessCodeAccepted` and `PasswordlessCodeRejected`; the latter carries a `reason` and no
  identifier, and has no `unknown_identifier` reason, because a listener logging one would rebuild
  the enumeration oracle in the application's audit log.

  **A code never satisfies a second factor, enforced structurally.** The only path reaching the
  token issuer is the one where no factor is enrolled; an enrolled account gets `202 mfa_required`
  and the ordinary challenge, with its own code sent for its own purpose. A code proves possession
  of a mailbox or number, which is what a password reset proves — if it carried
  `two-factor:verified`, mailbox access would walk through every route behind
  `laranail-authkit-two-factor`.

  **Non-disclosure is structural, not a wording choice.** An unregistered identifier mints a real
  but unsendable code row under a decoy identifier and a challenge cached with `user_id: null`, so
  verification runs identical code-store queries either way; nothing is sent and no event is
  dispatched. What is *not* equalised is stated in the docs: account-scoped lookups differ by one
  query, and timing equalisation is best-effort rather than asserted. There is no
  `disclose_unknown_identifier` switch.

  **The lockout is honoured but never fed**: a wrong code records no lockout failure, because that
  counter is the password's and feeding it would let anyone holding a challenge token lock a victim
  out of password sign-in. A successful sign-in calls `LoginRiskAssessor::record()` rather than
  dispatching a synthetic `Login` event.

  No account is created on first use — with a uniform response, creating one would make `start` an
  unauthenticated account-creation endpoint that fabricates a row for every typo and every probe.
- `Services\TwoFactorChallenges`, extracted so the password login and sign-in by code mint the
  challenge token in one place. Two inline copies of a cache key is how the two would have drifted
  into different namespaces, and the symptom would have been a challenge token the challenge
  endpoint reports as expired.
- `OneTimeCodeIdentity::forUnknown()`, which keys the submitted identifier with `app.key` before
  using it, so the code table holds no address even for an enumeration probe.

### Documentation

- `docs/two-factor-authentication.md` gains the three methods, channel enrolment, the destination
  and channel settings, the challenge body and the three bounds on attempts;
  `docs/one-time-codes.md` gains what a code proves, the binding, the delivery contract, supplying
  SMS and the sending limits; `docs/security.md` says plainly that the three factors are not one
  strength and why email is offered anyway; `docs/architecture.md` records why the code store and
  the two-factor service are concrete while delivery is a contract, and why the per-method
  differences are a `match` rather than four strategy classes. `docs/api-routes.md`,
  `configuration.md`, `events.md`, `environment.md`, `feature-scope.md`, `testing.md`,
  `troubleshooting.md`, `localization.md` and `UPGRADING.md` follow.
- Corrected in `docs/api-routes.md`: it said the two-factor endpoints are registered when
  `two_factor.enabled` is true, which is no longer true of the challenge endpoint, and that the
  challenge endpoint is throttled to five requests a minute, which was never true — the stacked
  `throttle` refused the second.

### Fixed

- **`PUT api/auth/user/password` can change a password** (AKR-AK-007). It never could: the
  current-password rule asked the configured `web` guard, which holds nobody on a bearer-token
  request, so every change answered 422 "does not match", and no test drove the route.
  `UpdateUserPassword` now checks the guard that authenticated the request -- `sanctum` on the API,
  and the right guard on a second web guard too -- and deletes the account's other session rows on
  every path, not only when a session guard signed the request in.

- **Two reset tests passed whatever the action did** (AKR-AK-006). Each wrapped the call in
  `try`/`catch` and asserted only inside the `catch`, so a reset that never threw ran no assertion.
  Both now fail unless validation refuses the password.

- **API sign-ins are risk-scored** (AKR-AK-001). The browser path records through Laravel's `Login`
  and `Failed` events; the API mints tokens without logging a guard in, so neither fired, and only
  sign-in by code recorded anything while `docs/feature-scope.md` promised every successful
  sign-in. Now a token issued on the password alone, or after a two-factor challenge, records a
  success, and a wrong password against a known account records a failure, on the API and on the
  package's own web controller alike. `Actions\AttemptEmailPasswordLogin`,
  `Http\Controllers\Api\LoginController` and `Api\TwoFactorChallengeController` each gain a
  `Services\LoginRiskAssessor` constructor dependency; all three are resolved from the container,
  so only code constructing them by hand is affected.
- **Sign-in by code records its sign-in when it completes** (AKR-AK-002). It recorded the success
  before checking for a second factor, so a sign-in that never answered its challenge was counted,
  and one that did was counted twice. With a factor owed, the challenge endpoint now records it.

- Every throttled 429 now carries `Cache-Control: no-store`, which RFC 6585 section 4 requires of a
  429 ("MUST NOT be stored by a cache"), and `Retry-After`, which it makes optional but which the
  locked 429 beside it has always set. Three paths were missing both: the dispatch seam's JSON
  branch, its `abort()` branch, and the copy `Api\LoginController` carried. They now read one
  `throttledResponse()` on `AbstractAttemptEmailPasswordLoginController`, so there is a single place
  for those headers to be set or lost. `Retry-After` carries the same `RateLimiter::availableIn()`
  value as `data.retry_after`, and a test pins the two to each other.

- `AccountLockout` granted a free login attempt whenever its counter row could not be read. The row
  is created by `insertOrIgnore` in the same transaction, so this needs the table to change
  underneath the request -- but PHP evaluates every attribute of a null row to null, which read as
  a fresh account with no failures, so the lockout silently stopped counting instead of refusing.
- The abstract email-verification controllers and `Api\PasswordlessLoginController` still read a
  nullable user and a nullable `TokenResult` on paths where neither can be null. The invariant now
  sits on `AbstractAuthController`, so every controller inherits it, and `PasswordlessOutcome`
  states it through `signedInToken()`.
- `Actions\UpdateUserProfileInformation` compared against an undeclared `$user->email` property.
- A dead docblock on `IssueTokenForUserInterface::execute()` declared `$abilities` non-nullable,
  contradicting the live one below it. PHP reads only the last docblock before a declaration, so it
  was ignored as well as wrong.

- `Api\LoginController::passed()` minted a token with no two-factor gate and no
  `Cache-Control: no-store`. It is unreachable through this package's own routes -- `store()` is
  overridden and answers every status itself -- but a consumer subclass that does not override
  `store()` reaches it through the parent, and would have been handed a token for an account with a
  confirmed second factor. It now forwards to `apiPassed()`. `failed()` and `throttled()` are
  unreachable for the same reason and keep their bodies: each answers a different envelope from the
  live path, and changing a shape a subclass depends on is a breaking change rather than a repair.

- `LoginController::passed()` built its token request from a nullable user, and no test exercises
  that method, so nothing surfaced it. It now reads `AuthResult::authenticated()`, which is total on
  a passed result.
- The authenticated user is resolved once per request through
  `Http\Controllers\Concerns\ResolvesAuthenticatedUser` instead of being read from
  `$request->user()` at each use -- `TwoFactorManagementController::show()` went back through the
  guard five times for one response -- and a route registered without authentication middleware now
  fails naming the route rather than as a TypeError inside a service.
- `EmailChange` read `$user->email` directly in four places; it now reads through `getAttribute()`,
  the accessor `TwoFactorAuthentication` already uses, with identical behaviour.

- Both lock-timeout degradations were dead code. They caught `Illuminate\Cache\LockTimeoutException`,
  which does not exist -- the class is `Illuminate\Contracts\Cache\LockTimeoutException` -- and a
  catch on a missing class never matches, so a cache-lock timeout propagated and the two-factor
  challenge answered 500 instead of refusing the code or returning the processing message.
- `encryptString()` and `decryptString()` were called through the `Encrypter` contract, which
  declares neither; they are `StringEncrypter`'s. The service now takes the bound contract and
  checks for the second at construction, so a non-conforming binding fails with a message naming
  what is missing rather than erroring at the first enrolment.
- `deleteToken()` and `validateWithBag()` were called through contracts that declare neither, so a
  custom password broker or validator would have been a PHP error -- in the deletion's case after
  rows had already been removed. Both are now guarded.

- Every throttle this package puts on a route now carries a key of its own. A bare `throttle:10,1`
  does not limit the route it is written on: the guest signature is `sha1($domain . '|' . $ip)` and
  the authenticated one is the user identifier, neither containing the route or the limit, so each
  route's throttle shared one counter with the group's `throttle:60,1` and every other route in the
  group, and each request spent a hit of each. `register`, `login`, `forgot-password`,
  `reset-password`, the two-factor management group and both email-verification routes are affected;
  their effective limits were lower than the numbers written. `PUT /user/profile-information` keeps
  the email-change key on purpose, because it can change the same address.

- The two-factor migration no longer collides with Fortify's own
  `2014_10_12_200000_add_two_factor_columns_to_users_table`. It shares three of the four columns, and
  `docs/installation.md` tells applications to publish this package's tag, so on any Fortify
  application the two met at `duplicate column name: two_factor_secret` and neither could run. Each
  column is now added only when absent. A rollback drops `two_factor_method`, which this package
  owns, and leaves Fortify's three where Fortify's migration has run -- dropping them would destroy
  another package's columns and the secrets in them; where it has not run, all four are dropped.

- `TwoFactorMigrationTest`'s two constraint assertions take a savepoint for their expected-to-fail
  inserts **on PostgreSQL only**. MySQL and MariaDB implicitly commit on DDL, so the transaction
  Laravel still counts is closed by then and the rollback fails with `1305 SAVEPOINT trans2 does not
  exist`; PostgreSQL keeps the transaction open across DDL and aborts it on a failed statement, so it
  is the one driver needing the savepoint. The decision is a pure predicate asserted for all four
  drivers, so a leg can catch a defect on a driver it has no server for.
- `TwoFactorMigrationTest`'s two constraint assertions now run their expected-to-fail inserts in a
  savepoint. On PostgreSQL a failed statement aborts the whole transaction, so the assertions after
  each one answered `SQLSTATE[25P02]` -- which MySQL and SQLite do not do, so both cases passed on
  three of the four matrix drivers and failed only on the PostgreSQL leg in CI. The migration itself
  was not at fault; `docs/testing.md` records the trap.

### Fixed

- **A bare `throttle:n,1` on a route does not limit that route**, and
  `POST /two-factor/challenge` had carried one since it shipped. For a guest,
  `ThrottleRequests::resolveRequestSignature()` is `sha1($domain . '|' . $ip)` -- no route and no
  limit in it -- so every guest route in the group shares one counter and a route that stacks its
  own `throttle` on the group's spends two hits per request against that shared budget. Measured on
  `api` + `throttle:60,1` + `throttle:5,1`: the **second** code attempt answered 429, so a user who
  mistyped once could not retry for a minute. The two code routes now use named limiters with
  explicit `by()` keys (`authkit-two-factor-challenge`, `authkit-one-time-code-send`), configurable
  as `two_factor.challenge_attempts_per_minute` and `one_time_code.sends_per_minute`. Found because
  the per-account verification budget above could never be reached, so its guard could not pass.

### Added

- One-time-code delivery: `Contracts\OneTimeCodeChannelInterface`,
  `Contracts\OneTimeCodeChannelRegistryInterface` with `Services\OneTimeCodeChannelRegistry` bound
  as a singleton, and `Channels\MailOneTimeCodeChannel` registered as `mail`. The contract returns
  `void` and **throws** on failure, deliberately against the house precedent: `laranail/notifications`'
  own channel contract mandates failing soft through a boolean, which here would leave AuthKit
  holding a code that was never sent and a caller unable to tell.

  **No SMS channel ships.** `laranail/sms`' driver contract is
  `send(string $to, string $message): mixed`, so an adapter over it cannot distinguish success from
  failure -- which is the one thing this contract exists to establish. An application registers its
  own channel against the registry; `docs/one-time-codes.md` shows the shape.
- `Actions\SendTwoFactorCode::assertDeliverable()`, called by `beginChannel()` before it writes the
  method: a missing destination or an unregistered channel is a precondition, and a request refused
  on one now leaves no trace. Previously an SMS enrolment against an application with no phone
  column wrote `two_factor_method = 'sms'` and then refused -- inert, since `enabled()` needs a
  confirmation, but `show` reported a method the account does not have after a request that failed.
  A transport failure still leaves the method written and unconfirmed, which is retryable, because
  there the send was genuinely attempted.
- `Actions\SendTwoFactorCode` mints a code for an account, a purpose and a method and sends it,
  returning the masked destination so a caller need not resolve the destination twice. A failed send
  drops the code it had already written: a code the user never received must not sit there looking
  live. It dispatches `OneTimeCodeSent` or `OneTimeCodeDeliveryFailed`, whose `reason` is a
  classified value from `Enums\OneTimeCodeDeliveryFailure` and never a transport's own message,
  which can quote the address it failed to reach.
- `Services\OneTimeCodeIdentity` binds a code to an account, a purpose and a method, keyed with
  `app.key`. Three properties follow, each guarded: a code minted for one step cannot be presented
  at another (all twelve ordered pairs of purposes), a code for one account cannot be accepted for
  another -- including the same id in a second table -- and no address or phone number is an input,
  so the code table holds no contact data at all. Rotating `app.key` invalidates every outstanding
  code, the same fail-closed behaviour a TOTP secret already has.
- `Support\DestinationMask`, so the "where did it go" hint has one implementation rather than one
  per response that renders it. It never returns a non-empty destination unchanged and splits on
  character boundaries, not bytes.
- `OneTimeCodes::forget()`, with its two callers: disabling a factor, and deleting an account.
  Without it a code minted moments before a disable is still live after a re-enrol inside its
  window, and a deleted account's codes outlive the row they prove possession of. It checks the
  table rather than catching the failure, because `DeleteUser` runs in a transaction and a failed
  statement aborts the whole transaction on PostgreSQL.
- `two_factor.destinations.*` and `two_factor.channels.*`, and a `one_time_code` block holding the
  resend cooldown, the daily cap and a **per-account** verification budget. That last one is not
  belt-and-braces: issuing a new code resets the store's own `attempts`, so five wrong guesses, a
  resend and five more would otherwise bypass it without limit.
- `TwoFactorMethod` gains `EMAIL` and `SMS`, and `TwoFactorAuthentication::enabled()` is an
  exhaustive match over it that **reads no configuration at all**. `two_factor.enabled` gates the
  enrolment and challenge endpoints and `two_factor.methods.*` gates what may be enrolled; neither
  may waive a factor an account has already enrolled, which is the regression the API login's
  condition already documents. A registry lookup there would be the same bug wearing a new mask: if
  a destination or channel goes away the account is reachable by recovery code only, which is locked
  out rather than waved through. A stored method that is not a case reads as no factor, so a direct
  write of an unknown value fails closed.

  Nothing enrols a channel yet: this adds the methods, not the delivery.
- `codeRulesFor()` and `proofRulesFor()` replace written-out code rules in the two-factor
  controllers. The first is the account's own method -- six digits for an authenticator, the
  one-time-code store's own rules for a channel, so a configured length of 8 cannot be rejected by a
  hardcoded `size:6`. The second is the bound where a recovery code is accepted as well, computed
  from both lengths rather than written as `min:6|max:21`, which is what it still produces for an
  authenticator.
- **Breaking for an existing install.** The two-factor migration creates `two_factor_method` as
  `string(20)` rather than `enum('none', 'totp')`, and a second migration under the same
  `laranail::authkit-two-factor-migrations` tag relaxes an existing enum column in place. Republish
  the tag and migrate. `$table->enum()` compiles to a native `ENUM` on MySQL and MariaDB and to a
  `varchar` plus a `CHECK` on PostgreSQL and SQLite, so adding a method meant altering the
  application's own users table three different ways -- and on PostgreSQL `enum(...)->change()`
  fails outright, because `compileChange()` interpolates `varchar(255) check (...)` into
  `alter column ... type ...`. Verified against the installed framework's own grammars rather than
  assumed.

  The enforcement given up was already absent in practice: the suite had run the whole two-factor
  surface against a plain string column since it was written, because the package's migration path
  cannot be loaded beside Fortify's. `Enums\TwoFactorMethod` is now the only allow-list, and an
  architecture test requires every write of the column to name a case rather than a literal. On
  MySQL and MariaDB the relax migration is a table copy under a metadata lock; the per-driver costs
  and the rollback refusal are in `UPGRADING.md`.
- `docs/installation.md` names the supported databases for the first time: SQLite, MySQL 8.4,
  MariaDB 11.4 and PostgreSQL 17, which is what CI runs. A migration now refuses any other driver by
  name rather than guessing at its SQL.
- `TwoFactorAuthentication` names each proof it checks: `beginTotp()` for TOTP enrolment,
  `verifyChallenge()` for a factor at the login challenge, and `verifyStepUp()` for a factor
  authorizing a privileged change (disabling the factor, rotating recovery codes). The enrolment
  proof keeps its own name, `confirm()`. The two verify methods share a body today and will not: a
  channel challenge consumes a code sent when the challenge was issued, while a step-up mints and
  sends its own, and a boolean parameter switching that is two methods.
- `Support\AccountKey` owns the definition of "the same account", which was
  `AccountLockout::keyFor()`. That method is retained and forwards to it, so no caller changed and
  keys already stored still match; a feature that can be switched off no longer owns a definition
  that cannot.
- `composer test` now passes `--no-coverage`, matching what CI runs. It previously exited 1 on a
  clean tree — 217 tests passing, then `No code coverage driver is available` from the parallel
  runner, because `phpunit.xml` carries a `<coverage>` block while CI sets `coverage: none` and
  passes `--no-coverage`. The local gate was red for everyone while CI was green, which is how a
  gate stops being read. `composer test-coverage` keeps the coverage run available.
- The documentation standard is now enforced rather than described. A new architecture guard
  asserts that every `docs/` page ends at the index and is linked from the README, that each has
  exactly one top-level heading, that the documented `AUTHKIT_*` names and the ones the config
  actually reads are the same set, and that every migration publish tag the provider registers
  appears in `docs/installation.md` — derived from the provider, never a hand-written list. It
  immediately found a real defect: `installation.md` listed two of the four migration tags, so a
  reader following it could enable neither account lockout nor suspicious login. All five
  assertions were proven able to fail, including the page-count floor, which fires in every one
  of them when a page disappears.
- `docs/login.md` now points at suspicious login detection beside throttling and account lockout.
  The three are the login path's only optional controls and the first two stop an attempt while
  the third reports one, which is the distinction a reader of that page needs.
- - The lifecycle-event architecture guard admits `int` on a public event payload, and asserts a
  floor on the number of event files it inspected rather than merely that the list is non-empty —
  a glob that stops matching would otherwise report a clean result having inspected nothing. Both
  halves were proven able to fail: an object-typed property and a missing file each turn it red.

### Deprecated

- `TwoFactorAuthentication::begin()` and `::verify()`. Both forward -- `begin()` to `beginTotp()`,
  `verify()` to `verifyChallenge()` -- and keep their behaviour exactly, with a test asserting it.
  `laranail/authkit-preset` and applications call them, so they stay working; they may be removed
  in the next minor after 0.1. A caller authorizing a change rather than completing a login should
  move to `verifyStepUp()` rather than `verifyChallenge()`, because only the first will send its
  own code once the channels land.

### Removed

- The unread `Illuminate\Contracts\Cache\Repository $cache` parameter on
  `Api\LoginController::__construct()`. It was read until the challenge cache moved into
  `Services\TwoFactorChallenges` when `laranail/otp` was folded in, and the injection was left behind.
  It was `private`, so no subclass could have used it. The controller is resolved from the container
  on every route, so only code constructing it by hand with positional arguments is affected; nothing
  in the estate does.

- `Api\LoginController::passedForTest()`, an `@internal` method whose only caller was
  `tests/Feature/ApiLoginDispatchTest.php`. That test now reaches `passed()` through a test-local
  subclass, which is compiled against the real signature and so fails on a rename where the seam
  could not. It was marked `@internal` from the day it was added and nothing in the estate called it.

## [0.1.3] - 2026-11-30

### Added

- Opt-in database-backed account lockout with configurable failure threshold/duration, automatic expiry, authorized clearing and lock/unlock audit events, independent of IP/credential throttling.
- Locked-account responses for web/API login and enforcement for new tokens, pending API MFA and direct session sign-ins; publishable lockout migration and setup guide.

- Authenticated, password-confirmed account deletion API and `DeleteUserInterface`, with token/passkey/reset/session cleanup, pending email cancellation, soft-delete credential clearing and `AccountDeleting`/`AccountDeleted` extension events.

- Verified email changes with encrypted, expiring pending requests, single-use proofs sent to the new address, authenticated API management and lifecycle audit events.

- Immutable lifecycle events for registration, credential rejection, sessions, password/profile updates, token operations and two-factor management, with documented audit payloads and listeners.

### Changed

- Profile updates retain the active email and verification state until the new address is verified; reject duplicate addresses again at confirmation.

- Run shared facade/config-key guards and two-request state isolation checks alongside real driver-contract and published-config tests.
- Inject authentication service dependencies; retain documented line-level exceptions for public static compatibility APIs and framework-owned construction.

- Standardized the README, documentation navigation, installation and feature-scope guidance;
  added localization and troubleshooting references and corrected stale setup instructions.
- Aligned contribution guidance and GitHub issue/PR templates with the shared repository conventions.

- Three account-lockout tests asserted an exact `Retry-After: 120`, which is `locked_until - now`
  and so raced the clock: a second crossing between locking the account and reading the header
  yields 119. It surfaced on CI run 46449514800, where `PHP 8.5 · prefer-lowest` failed on 119
  while three sibling legs passed the identical code, and three local runs of the same tree under
  `prefer-lowest` passed. The tests now freeze the second, so the assertion stays exact instead of
  being widened to a range. Verified both ways: with 1.1s of real elapsed time injected the test
  passes frozen and fails unfrozen with CI's exact message.

## [0.1.2] - 2026-11-25

### Added

- Publishable English translations for package-owned messages and application language overrides.
- `AuthKit::SOCIAL_LOGIN` and `AuthKit::socialLoginEnabled()`. Social login's browser surface is a
  feature an application declares on `laranail.authkit.fortify.features`, rather than a flag inside
  `laranail/authkit-social-login`. The identifier lives here because the packages that must agree
  on it cannot see each other — the preset only suggests the social package, and the social package
  cannot reach the preset's enum — which is the problem `hasFeature()` was written for. Fortify
  receives the list verbatim and ignores a feature it does not know.
- Release workflow: a `workflow_dispatch` that re-runs a release against a tag that already exists. A release tag can never be moved or reused, so a run that died at `composer install` or in the SBOM step was previously unrecoverable.

### Changed

- A tag-driven release workflow: it builds the GitHub release body from this file's matching
  section, marks any `-` suffix as a pre-release, and attaches a CycloneDX SBOM. The package had
  none, which is why it has tags and no GitHub releases.
- CI gained a weekly scheduled run on the default branch. Nothing ran on a merge, so drift on
  `main` was invisible until an unrelated pull request went red.
- The architecture test suite now runs. `phpunit.xml` declared `Feature` and `Unit` only, so
  `tests/Architecture` — the credential-literal guard — was collected by nothing and had never
  executed.
- `laranail/package-tools` floor raised to `^0.1.13`, the first release carrying
  `AssertsNoFacadeCalls` and `AssertsNoStateLeak` — verified with `git ls-tree` across
  `v0.1.11`–`v0.1.15`. **The floor is ahead of what the code needs today**: the only guard this
  package runs is `AssertsNoLiteralCredentials`, which shipped long before `0.1.13`, so until those
  two traits are adopted the constraint tightens a consumer's floor for nothing. Kept rather than
  lowered because adopting them is the next step for these packages and the `prefer-lowest` leg has
  been proved against `v0.1.13`; the adoption is tracked, not assumed.
- The test harness generates its `app.key` per run. A placeholder literal is indistinguishable from
  a real key to a scanner, and it blocked any commit touching that file.

- CI now runs the package test suite on PHP 8.5 against MySQL, MariaDB, and PostgreSQL in addition
  to SQLite. The passkeys migration runs with the workbench, and a focused schema test covers the
  two-factor migration on every database driver.
- Release workflow: `Latest` is no longer asserted for every final tag. A `latest` dispatch input set to `false` lets a patch to an older line publish without demoting a newer one, and the tag shape is validated against the release conventions before anything is published.
- The credential-literal guard's `minFiles` floor now equals the number of files it actually inspects, so a glob that stops matching fails instead of reporting a clean tree.
- The web login runs one pipeline whatever the caller accepts, choosing the representation in `passed()`, `failed()` and `throttled()` rather than before the attempt. Observable for JSON callers of the browser login: a JSON login now establishes a session, and a user with two-factor enrolled gets `202 two-factor-required` where it previously answered `200 passed` with no session and no challenge.
- Release workflow: `permissions` is read-only at the top level and widened to `contents: write` on the release job only, so a job added later starts with no write access. The tag trigger is one pattern rather than two -- GitHub's `*` matches `.` and `-`, so `v*.*.*` already starts on `v0.1.0-rc.1`.

### Fixed

- Accept full 21-character recovery codes for two-factor challenges, disabling two-factor
  authentication, and regenerating recovery codes.
- **Fortify's feature set no longer depends on provider boot order.** `fortify.guard`,
  `fortify.views` and `fortify.features` are configured at register time rather than boot time.
  Fortify reads them in its own `boot()` and mounts its routes there, so whichever provider booted
  first decided the application's routes. Measured with the provider order as the only difference:
  Fortify first mounted `register`, `two-factor.login` and `password.request`; AuthKit first
  mounted none of them. Package discovery orders `laranail/authkit` before `laravel/fortify`, so an
  installed application got the second, while the test suite exercised the first.
  **This changes behaviour for anyone who was getting the first order:** Fortify no longer mounts
  registration or two-factor routes, because `laranail.authkit.fortify.features` does not list
  them. Add `'registration'` and `'two-factor-authentication'` to that key to keep those routes.
- The two-factor challenge fails cleanly instead of returning 500 when the stored secret cannot be
  decrypted (a rotated or mismatched `APP_KEY`), and when the configured cache store cannot provide
  a lock. Three of the stores Laravel ships are not lock providers: `apc`, `session` and `storage`.
- Release workflow: the CHANGELOG extractor stopped at the next version heading only, so the **last** section in the file ran to EOF and the release body ended in `[0.1.0]: https://...` link-reference lines. It now also stops at the link block.
- The API login challenges any user with two-factor enrolled and confirmed, instead of also requiring `laranail.authkit.two_factor.enabled`. That flag is written by `laranail/authkit-preset` at register time from Fortify's feature list, so its value depended on which provider registered first -- and moving this package's own Fortify configuration into `packageRegistered()` flipped it to false for an application that had published `config/fortify.php` with two-factor on. A Sanctum token was then issued on the password alone to a user with TOTP enrolled. The browser login never had this: it asks the service and nothing else, and the API path now matches it. Note the flag's default is `false`, so a core-only install never challenged an enrolled user at all. `laranail.authkit.two_factor.enabled` and `AuthKit::twoFactorEnabled()` are kept and now have no reader inside these packages -- the two-factor routes were never gated on them. Neither is removed; what the key should gate instead is a separate decision.
- Three comments and a test docblock said `Cache::lock()` on a store that is not a `LockProvider` throws `BadMethodCallException`. It raises PHP's `Error: Call to undefined method`: none of `ApcStore`, `SessionStore` or `StorageStore` declares `lock()` or `__call`, and `Repository::__call` forwards straight to the store. The behaviour was already correct; the stated reason was not.
- `TwoFactorResilienceTest`'s lock-less case asserted only that a wrong code fails, which held just as well when the lock-less branch denied everything -- proved by making it `return false;`, which left all three tests in the file green. It now asserts a correct code verifies.

## [0.1.1] - 2026-11-13

### Added

- **Username-based password login.** `laranail.authkit.login.identifiers` names the user columns an
  identifier is matched against, in order, and `laranail.authkit.login.field` names the request input
  it arrives in. Both default to email, so existing forms, API clients and validation are unchanged
  until a second identifier is configured. Validation is derived from the list rather than configured
  separately, so it cannot describe a mode the lookup does not implement. The application owns the
  `username` column, its uniqueness constraint and its registration validation — AuthKit does not own
  the users table and ships no migration for it. See `docs/login.md`. Closes
  [#65](https://github.com/laranail/authkit/issues/65).
- **Explicit, secure identity linking.** `IdentityLinkingInterface` lets a provider package attach a
  sign-in method to an already authenticated user without that path ever being able to sign anyone
  in. A link attempt requires a recently confirmed credential, carries a single-use token bound to
  the initiating user, guard, provider and authentication context, and refuses an external identity
  owned by another account — never switching the current user and never transferring the identity.
  The surface accepts no email address at all, so a matching address cannot become authorisation.
  See `docs/identity-linking.md`. Closes [#64](https://github.com/laranail/authkit/issues/64).
- The two-factor middleware is registered under the vendor-scoped alias `laranail-authkit-two-factor`
  (`AuthKitServiceProvider::TWO_FACTOR_MIDDLEWARE`). `NamingConventionTest` asserts it, and that no
  other bare alias is registered, against the live router.
- A configurable token issuer registry with Sanctum as the default, allowing integration packages
  such as AuthKit OAuth to add token drivers without replacing AuthKit's existing issuer.

- **Opt-in TOTP two-factor authentication for API clients.** Login can return a short-lived MFA challenge; clients can verify TOTP or recovery codes, manage enrollment and recovery codes, and protect routes with the `two-factor` middleware. Verified API tokens receive a `two-factor:verified` ability. The `two_factor_method` field defaults to `none` and is ready for future methods.

- A `NamingConventionTest` that asserts the public names against the **live registries** on a booted
  application, rather than the provider source, so the guard survives a refactor.

### Changed

- **Test credentials are generated at run time.** Passwords, secrets and tokens in the tests and the
  workbench factory come from package-tools' `TestCredentials`, so no literal reaches the repository
  for a secret scanner to report. `tests/Architecture/NoLiteralCredentialsTest.php` fails the suite
  on any literal left behind. The `laranail/package-tools` floor is now `^0.1.10`, the first release
  that also ships `assertCredentialPurposesAreWordsIn()`: a second test keeps every
  `TestCredentials` purpose a single plain lowercase word, since a secret scanner reads a compound
  purpose as the password.

- Pull requests run `composer pint` (Pint with the shared laranail config, check-only) in a new
  *Code style* workflow.

- The `vcs` repository entries for `laranail/captcha`, `console`, `db-tools` and `enumerator` are gone. Nothing in this package's
  `require` or `require-dev` closure pulls them in (`composer why` finds none of them installed),
  so they only told Composer to clone repositories it never used. The Packagist exclusion for
  `laranail/*` stays.

- `composer.json` `authors` email is `opensource@simtabi.com`, the community metadata address,
  replacing `hello@simtabi.com`.
- Password updates, password resets, and API logout now revoke tokens through the registered token
  issuers, so integrations can revoke their tokens through the same AuthKit actions.

- **Breaking. Social login moved to `laranail/authkit-social-login`.** Fifteen classes, the `socials`
  migration, its factory and the `social` config block left this package. See
  [UPGRADING.md](UPGRADING.md); `rector-migrate-social.php` codemods the class renames.

  The config key moved from `laranail.authkit.social.*` to `authkit-social-login.*`, in the new
  package's own `config/authkit-social-login.php` file. **Provider env variable names are unchanged** — `AUTHKIT_GOOGLE_CLIENT_ID`
  and the rest keep working, because renaming them would break deployed `.env` files with
  credentials silently resolving to null.

  `laravel/socialite`, `socialiteproviders/manager` and `laranail/enumerator` are no longer required.
  All three were used only by social code, so the core no longer pulls Socialite into applications
  that never touch social login.

  The `laranail::authkit-social-login-migrations` publish tag is now published by the new package
  rather than this one. The migration filename is unchanged, so an application that has
  already run it will not run it again.

- Core documentation now describes social login as a separate package and points to its current
  guide, config key, and publish tags. The core provider contracts are documented as extension
  seams, not as shipped Socialite behavior.

- `testbench.yaml` no longer declares `Workbench\Database\Seeders\DatabaseSeeder` or
  `workbench/database/migrations`. Neither existed. `composer.json` dropped the matching
  autoload-dev root for the same reason.

- The PHP floor is `^8.4.1`, up from `^8.4`. `laranail/package-tools` and `laranail/console`
  are `^8.4.1`, so a resolver that took the manifest at its word and pinned the platform to
  8.4.0 could not install them. Dependabot does exactly that, and had been failing on it.

- **Breaking.** Renamed from `laranail/auth-kit` to
  `laranail/authkit`, and the namespace moved to `Simtabi\Laranail\AuthKit\`. The family now shares one root
  namespace with each sibling as a segment under it.
- **Breaking.** Every public name is vendor-scoped. Laravel keeps these in flat global maps, where
  a second package claiming the same key silently replaces the first:

| Surface | Before | After |
|---|---|---|
| Config key | `auth-kit` | `laranail.authkit` |
| Config file | `config/auth-kit.php` | `config/laranail/authkit.php` |
| Publish tags | `auth-kit-config`, … | `laranail::authkit-*` |
| Env prefix | `AUTH_KIT_*` | `AUTHKIT_*` |

- `laranail/package-tools` and `laranail/enumerator` are constrained as `^0.1` rather than
  `dev-main`. A `dev-` constraint in `require` propagates dev stability to every consumer,
  and the org convention states no laranail package carries one.

### Deprecated

- **The bare `two-factor` middleware alias.** Middleware aliases share one flat map, so a bare name
  collides with any application or package alias of the same name. It still enforces the same
  checks, through `DeprecatedTwoFactorAlias`, and logs one warning per process naming
  `laranail-authkit-two-factor`. The earliest release that could remove it is the next minor after 0.1.

### Removed

- `composer.lock` is no longer tracked. A library's lock records a resolution consumers never use.

### Fixed

- **Revoking all of a user's tokens could delete another user's.** With the token issuer registry, `SanctumTokenIssuer::revokeAll()` (called on every password reset and update) queried the token table by a morph type taken from configuration rather than the user's own, so a second token-bearing model with a colliding id (an Admin with id 5) revoked User 5's tokens and kept its own. It also queried that table for user models that hold no Sanctum tokens, failing the reset where the table does not exist. It now revokes through the user's own `tokens()` relation, and only for models that use Sanctum's `HasApiTokens`, as before the registry.
- The user-model exception named the old package.

## [0.1.0] - 2026-10-19

### Added

- The headless core: credential login with throttling by identifier, IP and guard; session
  regeneration and invalidation; Sanctum token issuance behind a registry; two-factor enrolment,
  challenge and recovery codes; passkey wiring; browser-session management; Turnstile support; the
  API surface under `laranail.authkit.api`; and Fortify's user-creation, profile, password and
  reset actions bound to AuthKit's own.

[Unreleased]: https://github.com/laranail/authkit/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/laranail/authkit/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/laranail/authkit/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/laranail/authkit/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/laranail/authkit/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/laranail/authkit/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/laranail/authkit/compare/v0.4.0...v0.5.0
[0.2.2]: https://github.com/laranail/authkit/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/laranail/authkit/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/laranail/authkit/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/laranail/authkit/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/laranail/authkit/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/laranail/authkit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/laranail/authkit/releases/tag/v0.1.0
