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

## Why the code store and the two-factor service are concrete

`Services\OneTimeCodes` and `Services\TwoFactorAuthentication` are `final` with no interface and no
container binding, and that is deliberate rather than an omission.

The seams above exist because a sibling package needs them. Nothing outside the core substitutes
either of these: the two-factor service is the authority on what a factor is, and swapping it would
mean swapping the definition rather than extending it. One implementation behind a contract is a
finding in this codebase, not a design. `Services\AccountLockout` — the nearest neighbour, also
stateless, config-reading and database-touching — has no binding line either; the provider just
resolves it.

**Delivery is the seam, and it has a contract**, because the number of implementations there is
genuinely open: every application has its own transport. That is the test to apply when adding
one — not file size, and not symmetry with whatever is already bound.

The one fact that would reverse this for the code store is a consumer needing a cache-backed rather
than database-backed store. Until that exists, the interface would have exactly one implementation
and one caller.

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

---

[← Docs index](../README.md#documentation)
