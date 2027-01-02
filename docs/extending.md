# Extending AuthKit

Every behaviour in the core can be changed from the application without editing the package: a
setting in the config file, a binding or decorator in a service provider, a named rate limiter, or
a listener on a lifecycle event.

## Declare it in one place

Call `AuthKit::configure()` from your own provider's `register()` and chain what the application
needs. Each call takes effect at once; there is nothing to finish the chain with.

```php
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Simtabi\Laranail\AuthKit\Enums\Feature;
use Simtabi\Laranail\AuthKit\Enums\LoginIdentifier;
use Simtabi\Laranail\AuthKit\Enums\RedirectTarget;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\AuthKit\Enums\ThrottledEndpoint;
use Simtabi\Laranail\AuthKit\Events\ProfileUpdated;
use Simtabi\Laranail\AuthKit\Support\AuthKit;

public function register(): void
{
    AuthKit::configure()
        ->features(Feature::Registration, Feature::ResetPasswords, Feature::EmailVerification)
        ->loginWith(LoginIdentifier::Email, LoginIdentifier::Username)
        ->requireTwoFactor()
        ->sessionTimeouts(idleMinutes: 60, absoluteMinutes: 1440)
        ->redirectTo(RedirectTarget::AfterLogout, '/')
        ->redirectUsing(fn (RedirectTarget $target): ?string => $target === RedirectTarget::AfterLogin ? '/home' : null)
        ->registrationAllowedWhen(fn (RegistrationPath $path, ?string $email, bool $default): bool => $default && str_ends_with((string) $email, '@example.com'))
        ->accountActiveWhen(fn (User $user, bool $default): bool => $default && $user->suspended_until === null)
        ->passwordRules(fn (array $rules): array => [...$rules, 'different:email'])
        ->limit(ThrottledEndpoint::Login, fn (Request $request): Limit => Limit::perMinute(5)->by($request->ip()))
        ->on(ProfileUpdated::class, RecordProfileChange::class)
        ->decorate(AccountLockoutInterface::class, fn (AccountLockoutInterface $inner) => new AuditedLockout($inner));
}
```

| Method | Does |
|---|---|
| `set($key, $value)` | any key of `config/laranail/authkit.php`; an unknown key throws |
| `features()`, `api()`, `loginWith()`, `requireTwoFactor()`, `sessionTimeouts()` | the common settings by name |
| `redirectTo()`, `redirectUsing()` | where sign-in, sign-out and the rest land; a `null` from the closure keeps the usual target |
| `registrationAllowedWhen()`, `accountActiveWhen()` | the closure is given the shipped answer, to narrow or overrule |
| `passwordRules()` | receives the policy's rules and returns the ones to apply |
| `limit($endpoint, $closure)` | replaces one limiter, named by `ThrottledEndpoint` |
| `on($event, $listener)` | listens to an event |
| `decorate()`, `replace()` | wraps or replaces a contract, see below |
| `when()`, `unless()`, `macro()` | conditions, and steps added by an application or add-on |

Keep in mind:

- Names come from the enums in `Simtabi\Laranail\AuthKit\Enums`. `loginWith()` also takes a
  string for a column of your own.
- It belongs in `register()`. Afterwards routes and middleware exist, so `configure()` throws.
- A hook that returns `true` where the shipped answer was `false` overrules it. Start from
  `$default &&` unless that is what you mean.
- A value set here wins over the same value in the config file.

## One call per kind of user

```php
AuthKit::configure()
    ->registerGuard('web', fn (GuardSetup $customers) => $customers
        ->primary())
    ->registerGuard('admin', fn (GuardSetup $admin) => $admin
        ->model(Administrator::class)
        ->resetTable('admin_password_reset_tokens')
        ->table(Table::Lockouts, 'tenant_lockouts', connection: 'tenant')
        ->rememberFor(120));
```

| Step | Does |
|---|---|
| `model()`, `provider()` | what the guard signs in; the provider is the guard's plural name unless set |
| `resetTable()` | gives the guard its own password broker |
| `table()` | names one of AuthKit's tables and its connection (`Table` enum) |
| `rememberFor()` | the remember-me lifetime, in minutes |
| `gates()` | which roles of this guard's users hold each ability, see below |
| `primary()` | the guard AuthKit and Fortify use |
| `when()`, `macro()`, `after()` | conditions and added steps; `authkit-preset` adds route mounting this way |

A registration is refused, with nothing written, when it would share a model, a provider or a reset
table with another, redefine an existing guard, or rename a table another registration already
named. `guard('admin')` only makes an existing guard the primary one.

> A table name holds for the whole application, even inside one guard's closure. AuthKit keeps each
> guard's rows apart inside the shared table; it does not create one table per guard.

## Roles and gates

Declare the abilities beside the guard whose users hold them:

```php
AuthKit::configure()
    ->registerGuard('staff', fn (GuardSetup $staff) => $staff
        ->model(Staff::class)
        ->gates([
            'manage-billing' => [StaffRole::Owner],
            'manage-staff' => [StaffRole::Owner, StaffRole::Admin],
            'work' => StaffRole::cases(),
        ]));
```

Each becomes a Laravel gate, so `can:manage-billing`, `@can` and `Gate::allows()` work as usual. The
role is read from the model's `role` attribute; name another with
`->gates($abilities, roleAttribute: 'position')`.

- Only this guard's exact model passes. A customer with a `role` of the same value is denied, and so
  is a model that extends it.
- A user with no role, or a role not listed, is denied. Strings are matched case-sensitively.
- An ability is declared once. If the application or another guard already defines it, boot fails
  instead of one definition replacing the other.
- The gates are defined after every provider has booted, so an application's own `Gate::before()`
  still applies to them.
- A gate answers for the request's current user. Keep `auth:<guard>` on the route, or use
  [`laranail-authkit-can`](route-authorization.md).

Write the call in a service provider's `register()`, like the rest of the chain. Gates and policies
an application writes itself belong in `boot()`.

A guard name may hold letters, digits, hyphens and underscores, because it ends up in middleware
strings, cookie names and throttle keys.

## Security policy per guard

A guard can ask more, or less, of its users than the application asks of everyone:

```php
AuthKit::configure()
    ->sessionTimeouts(idleMinutes: 60, absoluteMinutes: 1440)
    ->registerGuard('staff', fn (GuardSetup $staff) => $staff
        ->model(Staff::class)
        ->requireTwoFactor()
        ->sessionTimeouts(idleMinutes: 15, absoluteMinutes: 480));
```

The same closure takes `lockout(maxAttempts: 5, minutes: 30)`, `maxSessions(3)` and
`passwords(minLength: 20, maxLength: 128, checkBreached: true)`.

A guard's password settings apply to the NIST policy; with `passwords.policy` set to `application`,
Laravel's `Password::default()` decides for every guard. The minimum is never under 8, and
`requireTwoFactor()` on a guard does not lower it by itself.

A value the guard does not set is the application's: `sessionTimeouts(15, null)` keeps the
application's absolute lifetime. `requireTwoFactor(false)` excuses a guard from an application-wide
requirement. The shorter password minimum that goes with required two-factor applies only when the
whole application requires it.

## Where to call it

The whole chain belongs in a service provider's `register()`, and nothing on it is called from
`boot()`: `configure()` throws there. Steps that must wait, such as `gates()`, `limit()` and the
registries, are held back and applied after every provider has booted, without a second call from
you.

## Sign-in methods, channels and providers

```php
AuthKit::configure()
    ->oneTimeCodeChannel(TwoFactorMethod::SMS, TwilioCodeChannel::class)
    ->identityProvider(new IdentityProvider('okta', 'Okta', assertsEmailVerified: true))
    ->tokenIssuer('jwt', JwtIssuer::class)
    ->passwordless(sms: true)
    ->turnstile(config('services.turnstile.key'), config('services.turnstile.secret'))
    ->suspiciousLogin(threshold: 25);
```

## Steps the add-ons and the preset add

An installed package adds its own step to the same chain. Without the package the method does not
exist.

| Package | Step | Sets |
|---|---|---|
| `laranail/authkit-preset` | `preset()`, and `mount()` on a guard | pages, templates, branding, paths, redirects |
| `laranail/authkit-social-login` | `social()` | providers, linking, paths |
| `laranail/authkit-oauth` | `oauth()` | turns the server on; scopes, token lifetimes, paths |

```php
AuthKit::configure()
    ->features(Feature::Registration, Feature::SocialLogin)
    ->preset(fn (PresetSetup $preset) => $preset->branding(name: 'Acme'))
    ->social(fn (SocialSetup $social) => $social->linkByVerifiedEmail(false))
    ->oauth(fn (OAuthSetup $oauth) => $oauth->userModel(PassportUser::class));
```

`features()` takes the whole list. `authkit-ldap`, `authkit-sso` and `authkit-tenancy` add
`ldap()`, `sso()` and `tenancy()` from their next releases.

## Tables, notifications and logs

```php
AuthKit::configure()
    ->table(Table::Lockouts, 'tenant_lockouts', connection: 'tenant')
    ->lockout(maxAttempts: 10, minutes: 30)
    ->securityNotices()
    ->logEvents('security')
    ->notificationsUsing(fn (object $notifiable, Notification $notification): bool => ! $notifiable->prefersSms());
```

| Method | Does |
|---|---|
| `userModel()` | the model AuthKit signs in |
| `table()`, `withoutMigrations()` | names a table and its connection (`Table` enum), or leaves migrations to you; set before the first migrate |
| `lockout()`, `securityNotices()` | the account lockout and the change-notice mails |
| `logEvents($channel)` | one log line per AuthKit event: its name, `userType` and `userId`, never addresses |
| `notificationsUsing()` | return `false` to stop an AuthKit notification, for instance to send it another way |

To change the verification mail's wording, use `set('verification.notification', ...)`.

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
| `EmailAvailabilityInterface` | `Services\EmailAvailability` | per resolve | [Profile management](profile-management.md) |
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
