# Extending AuthKit

Every behaviour in the core can be changed from the application without editing the package: a
setting in the config file, a binding or decorator in a service provider, a named rate limiter, or
a listener on a lifecycle event.

## Choose the lever

| To change | Use | Where |
|---|---|---|
| A threshold, a lifetime, a feature switch | the config file or its `AUTHKIT_*` variable | [Configuration](configuration.md), [Environment variables](environment.md) |
| How a service behaves, around or instead of the shipped one | a decorator or a replacement binding | [Decorate a service](#decorate-a-service) below |
| How many requests an endpoint accepts | a named limiter | [API routes](api-routes.md#throttles) |
| What happens after something changes | a listener | [Lifecycle events](events.md) |
| A credential check, login, logout or token issuance | the action contracts | [Actions and extension points](actions.md#container-contracts) |

## Decorate a service

Each service the core uses sits behind an interface in `Simtabi\Laranail\AuthKit\Contracts`, and
every class in the package, its controllers and actions included, asks the container for the
interface. Wrap one with Laravel's `extend()` from your own provider's `register()`:

```php
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;

public function register(): void
{
    $this->app->extend(AccountLockoutInterface::class, fn (AccountLockoutInterface $inner) => new AuditedLockout($inner));
}
```

`AuditedLockout` implements `AccountLockoutInterface`, forwards each method to `$inner`, and adds
what the application needs, such as writing each recorded failure to its own audit log. The
package's login action, its two-factor challenge and its token issuer all receive the decorator.

To replace a service outright, bind the interface to your own class instead:

```php
$this->app->bind(AccountLockoutInterface::class, CompanyLockout::class);
```

A replacement takes on the guarantees the shipped class makes. Read the interface's docblocks and
the feature's page before writing one: a lockout that never refuses, or a code store that compares
codes without a constant-time check, is a hole the package can no longer close.

## The service seams

| Interface | Shipped class | Lifetime | Feature |
|---|---|---|---|
| `AccountLockoutInterface` | `Services\AccountLockout` | per resolve | [Account lockout](account-lockout.md) |
| `BrowserSessionsInterface` | `Services\BrowserSessionService` | per resolve | [Browser sessions](browser-sessions.md) |
| `EmailChangeInterface` | `Services\EmailChange` | per resolve | [Profile management](profile-management.md) |
| `LoginRiskAssessorInterface` | `Services\LoginRiskAssessor` | per request (`scoped`) | [Suspicious login detection](suspicious-login.md) |
| `PasskeyCeremoniesInterface` | `Services\PasskeyCeremonies` | per resolve | [Passkeys](passkeys.md#over-the-token-api) |
| `PasswordConfirmationsInterface` | `Services\PasswordConfirmations` | per resolve | [API routes](api-routes.md#password-confirmation) |
| `PasswordNormalizerInterface` | `Services\PasswordNormalizer` | per resolve | [Passwords](passwords.md#unicode-normalisation) |
| `PasswordChangeRequirementsInterface` | `Services\PasswordChangeRequirements` | per resolve | [Passwords](passwords.md#forcing-a-password-change) |
| `OneTimeCodeLimitsInterface` | `Services\OneTimeCodeLimits` | per resolve | [One-time codes](one-time-codes.md) |
| `OneTimeCodesInterface` | `Services\OneTimeCodes` | per resolve | [One-time codes](one-time-codes.md) |
| `AuthKitSettingsInterface` | `Services\AuthKitSettings` | per resolve | [Policy settings](policy-settings.md) |
| `SettingsStoreInterface` | `Services\NullSettingsStore`, or `Services\LaranailSettingsStore` | per resolve, by `settings.store` | [Policy settings](policy-settings.md) |
| `SessionStatesInterface` | `Services\SessionStates` | per resolve | [Sessions](sessions.md) |
| `SecurityNoticesInterface` | `Services\SecurityNotices` | per resolve | [Lifecycle events](events.md) |
| `TurnstileInterface` | `Services\Turnstile` | singleton | [Security](security.md) |
| `TwoFactorAuthenticationInterface` | `Services\TwoFactorAuthentication` | singleton | [Two-factor authentication](two-factor-authentication.md) |
| `TwoFactorChallengesInterface` | `Services\TwoFactorChallenges` | per resolve | [Two-factor authentication](two-factor-authentication.md) |
| `UserValidationInterface` | `Services\UserValidationService` | per resolve | [Registration](registration.md) |
| `UserPresenterInterface` | `Services\UserPresenter` | per resolve | [API routes](api-routes.md#the-user-in-a-response) |

Each interface is bound to its class's name, so it resolves through that class's own binding and
keeps the lifetime in the table. A decorator registered with `extend()` keeps it too. A replacement
bound with `bind()` is built per resolve; bind it with `scoped()` when it holds anything derived from
a request, never with `singleton()`, because a long-running worker keeps a singleton across requests.

The shipped classes stay `final`: extend behaviour by wrapping, not by inheritance, so a class's
internals can change without breaking an application's subclass.

## Type against the interface in your own code

An application class that asks for `Services\AccountLockout` gets the shipped object even after the
interface has been decorated, so its calls skip the decorator. Ask for the interface.

## What is checked

`tests/Architecture/ServiceContractsTest.php` fails if any class in `src/` types one of the shipped
classes, or resolves one by class name, instead of its interface. `tests/Feature/ServiceDecorationTest.php`
checks each binding, that every public method of a shipped class is on its interface, that the
lifetimes above hold, and that a decorator receives the package's own calls during a real sign-in.

---

[← Docs index](../README.md#documentation)
