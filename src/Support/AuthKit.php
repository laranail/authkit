<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use LogicException;
use RuntimeException;
use InvalidArgumentException;
use Illuminate\Container\Container;
use Illuminate\Contracts\Session\Session;
use Illuminate\Validation\Rules\Password;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Rules\TurnstileRule;
use Simtabi\Laranail\AuthKit\Enums\RedirectTarget;
use Simtabi\Laranail\Password\Rules\StrongPassword;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Simtabi\Laranail\Password\Domain\Contracts\PasswordScorer;
use Simtabi\Laranail\AuthKit\Contracts\AuthKitSettingsInterface;

class AuthKit
{
    /**
     * Social login, as a feature an application declares rather than a config flag it flips.
     *
     * It lives here rather than in `laranail/authkit-social-login` because the packages that need
     * to agree on the name cannot see each other: the preset only *suggests* the social package,
     * and the social package cannot reach into the preset's enum. This is the common base both
     * require, which is the whole reason `hasFeature()` exists.
     *
     * Fortify receives this list verbatim and ignores a feature it does not know, so naming a
     * non-Fortify concern here costs nothing at runtime.
     */
    public const SOCIAL_LOGIN = 'social-login';

    /**
     * The session key holding a browser sign-in that still owes its second factor.
     *
     * Written by every browser first factor that stops at the challenge -- the preset's password
     * login and authkit-social-login's provider callback -- and read by the preset's challenge page,
     * which finishes the sign-in. Here for the same reason as `SOCIAL_LOGIN`: the packages that write
     * it and the one that reads it cannot see each other. The value is `user_id`, `guard` and
     * `remember`.
     */
    public const TWO_FACTOR_PENDING = 'authkit.two_factor_pending';

    /** Set once a second factor passes. Read it through `twoFactorVerified()`: it names no guard. */
    public const string TWO_FACTOR_VERIFIED = 'authkit.two_factor_verified';

    /** Which account passed it, for each guard. */
    public const string TWO_FACTOR_VERIFIED_FOR = 'authkit.two_factor_verified_for';

    /**
     * Resolves a redirect target ahead of this package's own config, or null to defer.
     *
     * @var (Closure(string): ?string)|null
     */
    protected static ?Closure $redirectResolver = null;

    public static function guard(): string
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return config(key: 'laranail.authkit.guard', default: 'web');
    }

    /**
     * The request input a password login reads its identifier from.
     *
     * Defaults to `email`, so a form or API client written against this package before usernames
     * existed keeps working untouched.
     */
    public static function loginField(): string
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $field = config(key: 'laranail.authkit.login.field', default: 'email');

        return is_string($field) && $field !== '' ? $field : 'email';
    }

    /**
     * The user columns a login identifier is looked up against, in the order they are tried.
     *
     * Email only by default. The list is the single source for both the lookup and the validation
     * rules, so a rule cannot describe a mode the lookup does not implement.
     *
     * @return list<string>
     */
    public static function loginIdentifiers(): array
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $identifiers = config(key: 'laranail.authkit.login.identifiers', default: ['email']);

        if (! is_array($identifiers)) {
            return ['email'];
        }

        $identifiers = array_values(array_filter(
            $identifiers,
            static fn (mixed $column): bool => is_string($column) && $column !== '',
        ));

        return $identifiers === [] ? ['email'] : $identifiers;
    }

    /**
     * Whether the only identifier configured is an email address.
     *
     * The discriminator for validation: an address can be validated as one, and anything wider
     * cannot, because a username is not an address.
     */
    public static function loginIsEmailOnly(): bool
    {
        return self::loginIdentifiers() === ['email'];
    }

    /**
     * Let a frontend package own the redirect targets.
     *
     * A package that ships the routes and views -- laranail/authkit-preset, or an application's
     * own layer -- has its own configuration key, and a user setting it reasonably expects it to
     * take effect. Without a seam the core silently reads only its own key, so the frontend's is
     * inert: configured, documented, and doing nothing.
     *
     * The resolver is consulted at read time rather than copied at boot, so a value changed after
     * the container has booted is still honoured. Returning null defers to this package's config.
     *
     * @param (Closure(string): ?string)|null $resolver
     */
    public static function resolveRedirectsUsing(?Closure $resolver): void
    {
        static::$redirectResolver = $resolver;
    }

    /**
     * Whether a Fortify-style feature is switched on in this package's own config.
     *
     * The frontend preset has its own richer feature list; this is the core's, so the API can
     * gate an endpoint without depending on a package that depends on it.
     */
    public static function hasFeature(string $feature): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return in_array($feature, (array) config(key: 'laranail.authkit.fortify.features', default: []), strict: true);
    }

    /**
     * The single switch for social login's user-facing surface: its buttons and its web routes.
     *
     * `laranail/authkit-social-login` reads this instead of a `web.enabled` flag of its own, so an
     * application declares the capability once, in the same list as every other AuthKit feature,
     * rather than in a second place that could disagree with the first.
     */
    public static function socialLoginEnabled(): bool
    {
        return self::hasFeature(self::SOCIAL_LOGIN);
    }

    public static function apiEnabled(): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (bool) config(key: 'laranail.authkit.api.enabled', default: true);
    }

    /**
     * The two-factor feature switch, kept as public API with no caller inside these packages.
     *
     * It used to be half of the API login's challenge condition, which made a config flag able to
     * waive a second factor a user had already enrolled -- and since its default is `false`, a
     * core-only install waived it always. `Api\LoginController` now asks
     * `TwoFactorAuthentication::enabled()` and nothing else, the way the preset's browser login
     * always has.
     *
     * `routes/api.php` gates the five `/user/two-factor*` **management** endpoints on it, so this
     * key decides whether a user can enrol. It does **not** gate `POST /two-factor/challenge`, which
     * is registered whenever the API is enabled: while it was gated, a core-only install answered
     * 202 with a challenge token addressed to a route that did not exist.
     *
     * What this key must never decide is whether an enrolled factor is required, which is the
     * regression above. This docblock once claimed the opposite -- "the two-factor routes have never
     * been gated on this key, so nothing here reads it now" -- which was wrong in both halves.
     */
    public static function twoFactorEnabled(): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (bool) config(key: 'laranail.authkit.two_factor.enabled', default: false) || self::twoFactorRequiredAnywhere();
    }

    public static function markTwoFactorVerified(Session $session, string $guard, Authenticatable $user): void
    {
        $session->put(self::TWO_FACTOR_VERIFIED, true);
        $session->put(self::TWO_FACTOR_VERIFIED_FOR . '.' . $guard, (string) $user->getAuthIdentifier());
    }

    /** The bare flag of an older sign-in counts only where one session guard is configured. */
    public static function twoFactorVerified(Session $session, string $guard, Authenticatable $user): bool
    {
        if ($session->get(self::TWO_FACTOR_VERIFIED_FOR . '.' . $guard) === (string) $user->getAuthIdentifier()) {
            return true;
        }

        $sessionGuards = array_filter(
            // @facade-call-exempt: Public static API reads the configured guards at call time, never retaining request state.
            (array) config(key: 'auth.guards', default: []),
            static fn (mixed $definition): bool => is_array($definition) && ($definition['driver'] ?? null) === 'session',
        );

        return count($sessionGuards) < 2 && $session->get(self::TWO_FACTOR_VERIFIED) === true;
    }

    /**
     * Whether every account must hold a second factor.
     *
     * Requiring a factor implies offering one, so this turns `twoFactorEnabled()` on: an
     * application that required a factor while leaving enrolment off would refuse every account
     * at the middleware and give it no way to comply.
     */
    public static function twoFactorRequired(?string $guard = null): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $own = $guard === null ? null : config(key: 'laranail.authkit.guard_policies.' . $guard . '.two_factor.required');

        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (bool) ($own ?? config(key: 'laranail.authkit.two_factor.required', default: false));
    }

    /** Whether the application, or any one guard, requires a second factor. */
    public static function twoFactorRequiredAnywhere(): bool
    {
        // @facade-call-exempt: Public static API reads the configured guards at call time, never retaining request state.
        $guards = array_keys((array) config(key: 'laranail.authkit.guard_policies', default: []));

        return self::twoFactorRequired()
            || array_any($guards, static fn (int|string $guard): bool => self::twoFactorRequired((string) $guard));
    }

    /**
     * The middleware on the routes that change an account: its password, profile, email and its
     * existence.
     *
     * The token middleware always. With `two_factor.required` on, the two-factor middleware too, so
     * a token issued on a password alone can enrol a factor and sign out -- those routes do not use
     * this list -- and change nothing else until it has answered one.
     *
     * @return list<string>
     */
    public static function accountMiddleware(): array
    {
        // Always present, and decided per request, so a session setting changed at runtime takes
        // effect without rebuilding the routes.
        return self::twoFactorRequiredAnywhere()
            ? [self::apiTokenMiddleware(), self::activeMiddleware(), AuthKitServiceProvider::TWO_FACTOR_MIDDLEWARE . ':required', self::unlockedMiddleware()]
            : [self::apiTokenMiddleware(), self::activeMiddleware(), self::unlockedMiddleware()];
    }

    /** Whether registration asks for a name (`registration.require_name`). */
    public static function registrationRequiresName(): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (bool) config(key: 'laranail.authkit.registration.require_name', default: true);
    }

    /** Whether registration asks for the password twice (`registration.confirm_password`). */
    public static function registrationConfirmsPassword(): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (bool) config(key: 'laranail.authkit.registration.confirm_password', default: true);
    }

    /** The middleware that refuses a token or session whose account may no longer sign in. */
    public static function activeMiddleware(): string
    {
        return AuthKitServiceProvider::ACTIVE_ACCOUNT_MIDDLEWARE;
    }

    /** The middleware that refuses a locked or expired token or browser session. */
    public static function unlockedMiddleware(): string
    {
        return AuthKitServiceProvider::UNLOCKED_MIDDLEWARE;
    }

    /**
     * The middleware that requires the current API token to carry the given abilities/scopes.
     *
     * Accepts Sanctum abilities and Passport scopes alike; a wildcard token satisfies any
     * requirement, and an empty list of required abilities is refused fail-closed.
     */
    public static function tokenAbilityMiddleware(string ...$abilities): string
    {
        $middleware = AuthKitServiceProvider::TOKEN_ABILITY_MIDDLEWARE;

        return $abilities === [] ? $middleware : $middleware . ':' . implode(',', $abilities);
    }

    /**
     * The rules a new password must satisfy, spliced between `string` and `confirmed`.
     *
     * Static for the reason the requests' own `rulesFor()` are: Fortify calls the actions without
     * an HTTP request, and both paths must validate against the same rules.
     *
     * A guard may set its own lengths and breach check (`GuardSetup::passwords()`). Without a guard
     * named, the request's is used.
     *
     * @return list<mixed>
     */
    public static function passwordRules(?string $guard = null): array
    {
        $contextFields = array_values(array_unique(['email', 'name', ...self::loginIdentifiers()]));

        $rules = self::passwordPolicyName() === 'application'
            ? [Password::default()]
            : self::nistPolicy($guard)->rules(
                // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
                serviceName: (string) config(key: 'app.name', default: ''),
                contextFields: $contextFields,
                // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
                hashDriver: (string) config(key: 'hashing.driver', default: 'bcrypt'),
            );

        if (self::scoresPasswordStrength()) {
            $rules[] = self::strengthRule($contextFields);
        }

        $app = Container::getInstance();

        return $app->bound(AuthKitBuilder::PASSWORD_RULES)
            ? array_values($app->make(AuthKitBuilder::PASSWORD_RULES)($rules))
            : $rules;
    }

    /**
     * What the active password policy asks for, for a form to show beside the field.
     *
     * Read from the same settings `passwordRules()` validates against, so the hint follows an
     * administrator's policy settings rather than a copy of them. With the `application` policy it
     * describes Laravel's `Password::default()`. A form that shows no hint sends most first
     * submissions back: the NIST minimum is 15 characters, which few people guess.
     *
     * `scores_strength` says whether `passwords.strength` adds a zxcvbn score, which a form can only
     * describe, not predict: a meter beside the field is laranail/password's own endpoint.
     *
     * @return array{policy: string, min_length: int, max_length: ?int, checks_breached: bool, mixed_case: bool, letters: bool, numbers: bool, symbols: bool, scores_strength: bool}
     */
    public static function passwordRequirements(?string $guard = null): array
    {
        if (self::passwordPolicyName() === 'application') {
            $applied = Password::default()->appliedRules();

            return [
                'policy'          => 'application',
                'min_length'      => (int) $applied['min'],
                'max_length'      => is_int($applied['max']) ? $applied['max'] : null,
                'checks_breached' => (bool) $applied['uncompromised'],
                'mixed_case'      => (bool) $applied['mixedCase'],
                'letters'         => (bool) $applied['letters'],
                'numbers'         => (bool) $applied['numbers'],
                'symbols'         => (bool) $applied['symbols'],
                'scores_strength' => self::scoresPasswordStrength(),
            ];
        }

        $policy = self::nistPolicy($guard);

        return [
            'policy'          => 'nist',
            'min_length'      => $policy->minLength,
            'max_length'      => $policy->maxLength,
            'checks_breached' => $policy->checkBreached,
            'mixed_case'      => false,
            'letters'         => false,
            'numbers'         => false,
            'symbols'         => false,
            'scores_strength' => self::scoresPasswordStrength(),
        ];
    }

    /**
     * A dedicated boolean, not a Fortify feature name.
     *
     * The `SOCIAL_LOGIN` constant above lives here because two packages that cannot see each other
     * have to agree on a string. Sign-in by code has no such pair: the core owns the key and is its
     * only reader. It is also a login path that mints tokens, which is the class of switch whose
     * docblock already carries a warning, and nothing is ever *enrolled* in it -- so an off flag
     * removes the endpoints unambiguously, with no account state it could be waiving.
     */
    public static function passwordlessEnabled(): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (bool) config(key: 'laranail.authkit.passwordless.enabled', default: false);
    }

    /**
     * The channels a caller may ask for, which is not the same as the channels that can deliver.
     *
     * A channel switched off here is refused in validation, before anything is resolved or sent.
     * SMS ships off: see `docs/security.md` -- passwordless by email adds no trust assumption the
     * account did not already rest on, while SMS adds SIM swap and lets an unauthenticated caller
     * make an arbitrary phone ring on the application's bill.
     *
     * @return list<string>
     */
    public static function passwordlessChannels(): array
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $channels = (array) config(key: 'laranail.authkit.passwordless.channels', default: ['email' => true]);

        return array_values(array_keys(array_filter($channels, static fn (mixed $on): bool => (bool) $on)));
    }

    /** The token backend `tokens.driver` names: `sanctum` by default, or one a sibling package registers. */
    public static function tokenDriver(): string
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (string) config(key: 'laranail.authkit.tokens.driver', default: 'sanctum');
    }

    public static function apiPrefix(): string
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (string) config(key: 'laranail.authkit.api.prefix', default: 'api/auth');
    }

    /**
     * The prefix every API route name carries.
     *
     * Bare names such as `api.login` sit in a flat global registry that the host application and
     * every other package share, so a second claimant silently wins.
     */
    public static function apiRouteNamePrefix(): string
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (string) config(key: 'laranail.authkit.api.name_prefix', default: 'laranail-auth-api.');
    }

    /** @return array<int, string> */
    public static function apiMiddleware(): array
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (array) config(key: 'laranail.authkit.api.middleware', default: ['api']);
    }

    /**
     * Authentication middleware for API endpoints that accept AuthKit-issued bearer tokens.
     * Multiple guards let Sanctum and Passport coexist without changing the default issuer.
     */
    public static function apiTokenMiddleware(): string
    {
        $guards = array_values(array_filter(
            // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
            (array) config(key: 'laranail.authkit.api.token_guards', default: ['sanctum']),
            is_string(...),
        ));

        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        if (config(key: 'laranail.authkit-oauth.enabled', default: false)) {
            // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
            $guards[] = (string) config(key: 'laranail.authkit-oauth.passport.guard', default: 'passport');
        }

        return 'auth:' . implode(',', array_unique($guards ?: ['sanctum']));
    }

    /** Declare what AuthKit should do, from a service provider's register(). */
    public static function configure(): AuthKitBuilder
    {
        // @facade-call-exempt: Public static entry point an application calls in register(), where there is nothing to inject it into.
        $app = app();

        if ($app->bound(AuthKitBuilder::BOOTED)) {
            throw new LogicException("AuthKit::configure() must be called from a service provider's register(): routes and middleware are already set up.");
        }

        return new AuthKitBuilder($app);
    }

    public static function redirect(string $key, string $default = '/'): string
    {
        $app = Container::getInstance();

        // The application's own hook answers ahead of any package's resolver.
        $target = RedirectTarget::tryFrom($key);

        if ($target !== null && $app->bound(AuthKitBuilder::REDIRECTS)) {
            $resolved = $app->make(AuthKitBuilder::REDIRECTS)($target);

            if (is_string($resolved) && $resolved !== '') {
                return $resolved;
            }
        }

        if (static::$redirectResolver !== null) {
            $resolved = (static::$redirectResolver)($key);

            if (is_string($resolved) && $resolved !== '') {
                return $resolved;
            }
        }

        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return config(key: "laranail.authkit.redirects.{$key}", default: $default);
    }

    public static function afterLoginRedirect(): string
    {
        return self::redirect('after_login', '/dashboard');
    }

    public static function afterRegistrationRedirect(): string
    {
        return self::redirect('after_registration', '/dashboard');
    }

    public static function afterLogoutRedirect(): string
    {
        return self::redirect('after_logout', '/');
    }

    public static function afterPasswordResetRedirect(): string
    {
        return self::redirect('after_password_reset', '/login');
    }

    public static function afterEmailVerificationRedirect(): string
    {
        return self::redirect('after_email_verification', '/dashboard?verified=1');
    }

    /**
     * @return array<int, string|TurnstileRule>
     */
    public static function turnstileRules(): array
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        if (! config(key: 'laranail.authkit.turnstile.enabled', default: false)) {
            return [];
        }

        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $route = request()->route();
        if ($route === null || ! in_array('web', (array) $route->middleware(), true)) {
            return [];
        }

        return [
            'required',
            // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
            app(TurnstileRule::class),
        ];
    }

    /** Whether `passwords.strength` adds laranail/password's zxcvbn score to the rules. */
    private static function scoresPasswordStrength(): bool
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return (bool) config(key: 'laranail.authkit.passwords.strength', default: false);
    }

    /**
     * laranail/password's strength rule, scored against the form's own details. That package is
     * suggested, not required, so a missing one is reported here, where the switch is first used.
     *
     * Resolved from the container, never constructed: the rule takes a scorer, a translator and
     * the shared PasswordPolicy, so `new StrongPassword(...)` would need all three and a call
     * supplying none of them no longer parses. That is the point of the merge — this rule and
     * the package's generators now read one policy, where two packages could each be configured
     * correctly and still disagree.
     *
     * @param list<string> $contextFields
     */
    private static function strengthRule(array $contextFields): StrongPassword
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        if (! class_exists(StrongPassword::class) || ! app()->bound(PasswordScorer::class)) {
            throw new RuntimeException('laranail.authkit.passwords.strength is on, but laranail/password is not installed or its service provider is not registered.');
        }

        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        return app(StrongPassword::class)->against($contextFields);
    }

    /** @return 'nist'|'application' */
    private static function passwordPolicyName(): string
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $policy = config(key: 'laranail.authkit.passwords.policy', default: 'nist');

        if ($policy !== 'nist' && $policy !== 'application') {
            // An unknown value must not fall back to anything weaker than what was asked for.
            throw new InvalidArgumentException(sprintf(
                "laranail.authkit.passwords.policy must be 'nist' or 'application', got %s.",
                var_export($policy, true),
            ));
        }

        return $policy;
    }

    /** The NIST policy as the settings store currently configures it. */
    private static function nistPolicy(?string $guard = null): PasswordPolicy
    {
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $guard ??= app(ActiveGuard::class)->resolve(app('request'));
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $own = (array) config(key: "laranail.authkit.guard_policies.{$guard}.passwords", default: []);

        // The lengths and the breach check may come from the settings store; the policy itself may not.
        // @facade-call-exempt: Public static compatibility API resolves current configuration/request at call time, never retaining request state.
        $settings = app(AuthKitSettingsInterface::class);
        $minimum = self::twoFactorRequired()
            ? ($settings->integer(PolicySetting::PasswordsMinLengthWithSecondFactor) ?? PasswordPolicy::MULTI_FACTOR_MINIMUM)
            : ($settings->integer(PolicySetting::PasswordsMinLength) ?? PasswordPolicy::SINGLE_FACTOR_MINIMUM);

        // A guard's own `requireTwoFactor()` does not lower the minimum by itself: its account may
        // sign in on another guard that asks for the password alone.
        return new PasswordPolicy(
            minLength: $own['min_length'] ?? $minimum,
            maxLength: $own['max_length'] ?? $settings->integer(PolicySetting::PasswordsMaxLength) ?? PasswordPolicy::ACCEPTED_LENGTH,
            checkBreached: $own['check_breached'] ?? $settings->boolean(PolicySetting::PasswordsCheckBreached, default: true),
        );
    }
}
