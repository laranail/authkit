# Architecture

How the core is layered, what it delegates to Fortify, and the seams the sibling packages extend.

## The family

```
laranail/authkit           Simtabi\Laranail\AuthKit\           this package — headless core
laranail/authkit-preset    Simtabi\Laranail\AuthKit\Preset\    Blade scaffolding
laranail/authkit-sso       Simtabi\Laranail\AuthKit\Sso\       experimental scaffold (SAML/OIDC planned)
laranail/authkit-oauth     Simtabi\Laranail\AuthKit\OAuth\     OAuth server, apps and scopes
laranail/authkit-social-login Simtabi\Laranail\AuthKit\Social\ social login (Socialite)
laranail/authkit-tenancy   Simtabi\Laranail\AuthKit\Tenancy\   experimental scaffold (tenancy planned)
laranail/authkit-ldap      Simtabi\Laranail\AuthKit\Ldap\      experimental scaffold (LDAP planned)
```

The family shares one root namespace and each sibling is a segment under it. Two packages mapping
nested PSR-4 prefixes is fine: Composer's loader matches the longest prefix first, so
`Simtabi\Laranail\AuthKit\Preset\` resolves into the preset and everything shallower resolves
here.

## Layering

The intended shape is **form request → controller → action → service**, with DTOs in and result
objects out.

| Layer | Responsibility |
|---|---|
| Form request | Validation and authorization. Overridable by swapping the request, without touching the action. |
| Controller | HTTP shape only — resolve, delegate, respond. |
| Action | One use case, orchestration only. Behind a contract, container-bound. |
| Service | Reusable domain logic and infrastructure adapters. Unit-testable with no HTTP. |

Being honest about the current state: the middle two are partly collapsed. Several actions build a
validator inline instead of taking a form request, and there are more actions than services. That
is a known gap, not the target.

## What is delegated

Password reset, email verification, profile and password updates, and passkey ceremonies are
Fortify's. This package supplies the actions Fortify calls — `CreateNewUser`, `ResetUserPassword`,
`UpdateUserPassword`, `UpdateUserProfileInformation` — and configures which features are on.

That is a deliberate trade: first-party implementations for the flows where hand-rolling is most
dangerous, and this package's own actions where the shape matters more than the cryptography.

## Extension seams

The sibling packages exist only if these are real. Each is a container-bound contract:

| Seam | Purpose | Consumers |
|---|---|---|
| `SocialIdentityProviderInterface` | Describes a social identity provider to the social-login package and provider registry | social-login |
| `IdentityProviderRegistryInterface` | Registry for contributed identity providers | social-login |
| `IdentityLinkingInterface` | Credential-confirmed, single-use identity-link attempts | social-login |
| `TokenIssuerRegistryInterface` | Registers issuers and coordinates token revocation | social-login, oauth |
| `IssueTokenForUserInterface` | Token issuance, with ability scoping and expiry | all |
| `OneTimeCodeChannelInterface` | Delivers a one-time code to a destination | applications; no SMS channel ships |
| `OneTimeCodeChannelRegistryInterface` | Registers channels by name | applications, sub-packages |

**Sequencing rule.** Every one of these changes a published contract, so they land here before the
first sibling is written. A sub-package that has to edit the core to do its job is not extending
the core, it is forking it.

## Every service is a seam

Each service the core uses (`AccountLockout`, `OneTimeCodes`, `TwoFactorAuthentication` and eight
more) sits behind an interface in `Contracts\`, bound to the shipped class in the provider. Every
caller in the package asks for the interface, so an application can decorate or replace any of them
from its own provider; [Extending AuthKit](extending.md) lists them and shows how.

Until 2026-12-09 this section argued the opposite for the code store and the two-factor service:
nothing outside the core substituted them, and one implementation behind a contract is a finding in
this codebase. That reasoning holds for substitution. Decoration is a different need, and the owner
decided on 2026-12-09 that the core must be decoratable throughout: an application that wants to
audit, meter or adjust a service has to be able to wrap it without forking the package. The
`extend()` hook only reaches callers that ask the container for the abstract they extended, so
every caller types the interface and the shipped classes stay `final`.

Two rules keep this from costing anything at run time:

- **Each interface is bound to its class's name**, so it resolves through that class's own binding.
  A singleton stays one, and the per-request `LoginRiskAssessor` stays `scoped`.
- **`tests/Architecture/ServiceContractsTest.php` fails on any caller in `src/` that types or resolves
  a shipped class** rather than its interface, because that caller would silently skip an
  application's decorator.

**Delivery still has its own seam**, `OneTimeCodeChannelInterface`, with a registry, because there
the number of implementations is genuinely open: every application has its own transport.

## What differs per two-factor method, and why that is a `match`

Four narrow questions: whether a destination is needed, whether the user is shown a QR code or sent
a code, whether a proof is checked against Fortify's provider or the code store, and which
validation rules apply. Each is an exhaustive `match` over the backed enum, so a fifth method added
later is an `UnhandledMatchError` at the place that must decide, rather than a silent `default`
branch that quietly treats it as TOTP.

A strategy interface per method would be four classes carrying one short answer each, and the
compiler would stop telling us where a new method needs a decision.

**`Services\OneTimeCodes` is deliberately not one of them.** It is `final`, autowired, and bound
behind no contract, because nothing outside this package swaps the code store and one
implementation behind an interface is a finding rather than a design — the same reasoning that
leaves `Services\TwoFactorAuthentication` concrete. The fact that would reverse it is a consumer
needing a cache-backed rather than database-backed store.

Social-provider account linking and verified-email checks are implemented by
[`laranail/authkit-social-login`](https://github.com/laranail/authkit-social-login). The core exposes
the provider contract and registry that package uses; it does not implement Socialite flows.


## Migrations

Every migration the package ships follows these rules, and `tests/Architecture/MigrationStandardTest.php`
fails on a breach.

1. **One file per directory, and the directory is the publish tag.** Each directory under
   `database/migrations` holds one migration, and its name is the tag (`tables` is
   `laranail::authkit-table-migrations`). The one exception is `base`, which holds the three files that
   replace the skeleton's. A file may create several tables when they belong together: `tables` creates the
   five tables authkit keeps for itself.
2. **The directory decides how it loads.** A directory is handed to the migrator by
   `loadPackageMigrations()`, or it is publish-only and listed as such in
   `MigrationsOutOfTheBoxTest`. A migration that alters the application's own table, or replaces one
   of its files, is publish-only.
3. **Every `up()` is safe to run twice.** It checks `hasTable` or `hasColumn` before it creates or
   adds, so a database that already has the table, or an application that published an older copy,
   is left as it is.
4. **A released migration is not renamed or merged.** The migrator records migrations by name, so a
   renamed file runs again on every existing install, and `migrate:rollback` of a batch that recorded
   the old name reports it missing. A change ships as a new guarded file. Files are merged only
   before the release that carries them, with one deliberate exception: the five per-feature table
   migrations of 0.1.0 to 0.3.0 were merged into `tables` on 2026-12-11 at the owner's request. They
   were safe to merge because each now checks first, and their old publish tags are kept as deprecated
   aliases of the new one.
5. **A migration that replaces a framework file keeps the framework's file name**, so it takes that
   file's place and is recorded as already run. `base` does this, and
   `laranail::authkit.install-base` lists what it replaces first.
6. **Removing the application's own files is the application's choice**: `move`, `delete` or `keep`
   (`laranail.authkit.base_migrations.existing`), always listed before anything happens.
7. **Every migration has a `down()`.** It drops only what that migration may drop: the two-factor
   migration leaves Fortify's columns alone where Fortify's own migration ran.
8. **A `down()` that destroys something asks whether that is intended.** A listener on the migrator's
   `MigrationStarted` event (laranail/package-tools' `GuardMigrations`, registered by the provider)
   refuses before `down()` runs, outside `local`, `development`, `dev` and `testing` unless
   `laranail.authkit.rollback.allowed` is set. `migrate:rollback` is one keystroke from `migrate`, and
   these `down()` methods drop the columns holding every enrolled two-factor secret and recovery code,
   the tables holding issued tokens and passkeys, and -- in `base` -- the `users` table: the schema
   comes back on the next migrate, the rows do not. The refusal comes first, so nothing is dropped
   before it. The migrations carry no guard code. Eight of the nine carry `#[Destructive]` with a
   consequence that says what is at stake, and that attribute is what keeps a copy you published
   guarded: the listener finds a package file by where it lives and a published copy only by the
   attribute. The ninth is the two-factor upgrade, whose `down()` does nothing, so it carries none --
   and is refused anyway, because the listener guards by location. The list of environments is
   `laranail.authkit.rollback.environments`, deliberately the narrow four rather than package-tools'
   wider default, and the provider fills it in when an older published config replaced the block.
9. **Whether a migration has run is read through the framework's ledger**, `app('migration.repository')`,
   never a query against a table named in the migration. The table name and the connection belong to
   the application (`database.migrations`), so a literal `migrations` answers "nothing has run" for
   anyone who moved either -- and both migrations that ask use the answer to decide what to drop. The
   name is matched with `str_ends_with` in PHP, because `_` is a single-character wildcard in SQL
   `LIKE`.
10. **A migration imports no enum, service, action or model of authkit's own.** It is frozen history:
   a value renamed or removed in an enum, or a service whose signature changes, must not change what
   an already-run migration does, nor stop it loading. Column defaults are written out as literals.
   The one seam a migration may use is `Support\UserModelResolver`, small and deliberately stable; the
   table and connection a user-column migration alters come from it, never from the `Schema`
   facade's default connection. (`Support\RollbackGuard` was the second until the guard became a
   listener; it is deprecated and survives for copies published before then.) The attribute that names
   a consequence comes from laranail/package-tools, and PHP ignores an attribute whose class is absent,
   so it can never stop a migration loading.

---

[← Docs index](../README.md#documentation)
