<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Providers;

use Closure;
use Carbon\CarbonImmutable;
use Illuminate\Http\Request;
use Laravel\Fortify\Fortify;
use InvalidArgumentException;
use Laravel\Fortify\Features;
use Illuminate\Routing\Router;
use Laravel\Fortify\RoutePath;
use Laravel\Passkeys\Passkeys;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\SessionGuard;
use Illuminate\Cache\RateLimiter;
use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Client\Factory;
use Illuminate\Auth\Events\Verified;
use Simtabi\Laranail\AuthKit\Actions;
use Simtabi\Laranail\AuthKit\Channels;
use Simtabi\Laranail\AuthKit\Services;
use Illuminate\Database\Eloquent\Model;
use Simtabi\Laranail\AuthKit\Contracts;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Database\DatabaseManager;
use Illuminate\Validation\NotPwnedVerifier;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Simtabi\Laranail\Package\Tools\Package;
use Illuminate\Contracts\Auth\StatefulGuard;
use Laravel\Fortify\Actions\ConfirmPassword;
use Simtabi\Laranail\AuthKit\Models\Passkey;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Routing\UrlGenerator;
use Illuminate\Auth\Middleware\RequirePassword;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\Events\MigrationStarted;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Illuminate\Contracts\Routing\ResponseFactory;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Illuminate\Contracts\Notifications\Dispatcher;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Notifications\Messages\MailMessage;
use Laravel\Fortify\Actions\AttemptToAuthenticate;
use Simtabi\Laranail\AuthKit\Support\CurrentGuard;
use Simtabi\Laranail\AuthKit\Support\SessionOwner;
use Simtabi\Laranail\AuthKit\Events\EmailConfirmed;
use Simtabi\Laranail\AuthKit\Commands\DoctorCommand;
use Simtabi\Laranail\AuthKit\Support\AuthKitBuilder;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Simtabi\Laranail\AuthKit\Support\MigrationGuards;
use Simtabi\Laranail\AuthKit\Support\SessionRevocations;
use Simtabi\Laranail\AuthKit\Commands\InstallBaseCommand;
use Simtabi\Laranail\AuthKit\Events\AuthenticationFailed;
use Simtabi\Laranail\AuthKit\Events\PolicySettingChanged;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Laravel\Fortify\Http\Controllers\NewPasswordController;
use Laravel\Fortify\Http\Controllers\VerifyEmailController;
use Simtabi\Laranail\AuthKit\Listeners\SendSecurityNotices;
use Simtabi\Laranail\AuthKit\Support\ReportingPwnedVerifier;
use Laravel\Passkeys\Http\Controllers\PasskeyLoginController;
use Simtabi\Laranail\Package\Tools\Listeners\GuardMigrations;
use Illuminate\Contracts\Events\Dispatcher as EventDispatcher;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Simtabi\Laranail\AuthKit\Http\Middleware\AuthorizeForGuard;
use Simtabi\Laranail\AuthKit\Support\PasswordConfirmationStamp;
use Simtabi\Laranail\AuthKit\Http\Middleware\EndOverAgeSessions;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequireTokenAbility;
use Simtabi\Laranail\AuthKit\Http\Middleware\AuthenticateSessions;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequireActiveAccount;
use Simtabi\Laranail\AuthKit\Commands\RequirePasswordChangeCommand;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequirePasswordChange;
use Laravel\Passkeys\Http\Controllers\PasskeyRegistrationController;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequireUnlockedSession;
use Simtabi\Laranail\Package\Tools\Providers\PackageServiceProvider;
use Simtabi\Laranail\AuthKit\Http\Middleware\DeprecatedTwoFactorAlias;
use Laravel\Fortify\Http\Controllers\EmailVerificationPromptController;
use Simtabi\Laranail\AuthKit\Http\Middleware\StampPasswordConfirmation;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequirePasswordConfirmation;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequireOwnPasswordConfirmation;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequireTwoFactorAuthentication;

class AuthKitServiceProvider extends PackageServiceProvider
{
    /** The vendor-scoped middleware alias that requires verified two-factor authentication. */
    public const string TWO_FACTOR_MIDDLEWARE = 'laranail-authkit-two-factor';

    /** Refuses a credential that has not confirmed its password within `password_confirmation.timeout_seconds`. */
    public const string PASSWORD_CONFIRMED_MIDDLEWARE = 'laranail-authkit-password-confirmed';

    /** Refuses a locked or expired token or browser session; see `sessions.*`. */
    public const string UNLOCKED_MIDDLEWARE = 'laranail-authkit-unlocked';

    /** Refuses a token or session whose account may no longer sign in; see `accounts.*`. */
    public const string ACTIVE_ACCOUNT_MIDDLEWARE = 'laranail-authkit-active';

    /**
     * The vendor-scoped middleware alias that authorizes an ability against a named guard.
     *
     * A hyphen, never `::`: Laravel takes middleware parameters with `explode(':', $name, 2)`,
     * the way `throttle:60,1` does, so an alias containing `::` is looked up as the middleware
     * `laranail` with the parameter `:authkit-can` and is never found.
     */
    public const string AUTHORIZE_MIDDLEWARE = 'laranail-authkit-can';

    /** Holds an account flagged for a password change to the routes that change it. */
    public const string PASSWORD_CHANGE_MIDDLEWARE = 'laranail-authkit-password-change';

    /** Refuses a token that lacks the abilities/scopes a route names, e.g. `laranail-authkit-token-ability:user:read`. */
    public const string TOKEN_ABILITY_MIDDLEWARE = 'laranail-authkit-token-ability';

    public function configurePackage(Package $package): void
    {
        $package
            ->name('laranail/authkit')
            ->hasCommand(DoctorCommand::class)
            ->hasCommand(RequirePasswordChangeCommand::class)
            ->hasCommand(InstallBaseCommand::class)
            ->publish(
                paths: ['lang' => lang_path('vendor/laranail/authkit')],
                tag: 'laranail::authkit-translations',
            )
            ->publish(
                paths: ['config/laranail/authkit.php' => config_path(path: 'laranail/authkit.php')],
                tag: 'laranail::authkit-config',
            )
            ->publish(
                paths: ['database/migrations/tables' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-table-migrations',
            )
            // The five tags below are what this one replaced, kept so a command or a script written
            // against any of them still publishes the migration. Each publishes the same file.
            ->publish(
                paths: ['database/migrations/tables' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-passkey-migrations',
            )
            ->publish(
                paths: ['database/migrations/tables' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-lockout-migrations',
            )
            ->publish(
                paths: ['database/migrations/tables' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-suspicious-login-migrations',
            )
            ->publish(
                paths: ['database/migrations/tables' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-one-time-code-migrations',
            )
            ->publish(
                paths: ['database/migrations/tables' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-session-migrations',
            )
            ->publish(
                paths: ['database/migrations/two-factor' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-two-factor-migrations',
            )
            // Loaded like the two-factor directory above, because it repairs a column an older
            // release of this package created: an application upgrading from before 0.2.0 gets the
            // repair from `php artisan migrate`, as it did when this was part of that migration. It
            // finds nothing to change on a fresh install.
            ->publish(
                paths: ['database/migrations/two-factor-upgrade' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-two-factor-upgrade-migrations',
            )
            ->publish(
                paths: ['database/migrations/security-questions' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-security-question-migrations',
            )
            ->publish(
                paths: ['database/migrations/accountable-upgrade' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-accountable-upgrade-migrations',
            )
            // Publish-only, unlike the migration tags above: it alters the application's users table, so it
            // runs only once the application has chosen to publish it. loadPackageMigrations()
            // deliberately leaves this directory out. The username history table is not here -- that one is
            // authkit's own, created by the tables migration `php artisan migrate` loads.
            ->publish(
                paths: ['database/migrations/username-change' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-username-migrations',
            )
            // Publish-only too, and the only directory published under the application skeleton's own
            // file names, so that it replaces those files. `laranail::authkit.install-base` lists
            // what it replaces before publishing; loadPackageMigrations() leaves it out.
            ->publish(
                paths: ['database/migrations/base' => database_path(path: 'migrations')],
                tag: 'laranail::authkit-base-migrations',
            );
    }

    public function packageRegistered(): void
    {
        $this->mergeConfigFrom(path: $this->packagePath('config/laranail/authkit.php'), key: 'laranail.authkit');
        $this->keepRollbackEnvironments();

        // At register time, not boot. Fortify reads fortify.features and fortify.views in its own
        // boot() and mounts its routes there unless routing is ignored, so configuring them from a
        // boot() made the application's route set depend on which provider booted first -- and
        // discovery orders laranail/authkit before laravel/fortify, the opposite of what this
        // suite used to test. configureFortify() also calls Fortify::ignoreRoutes() there, before
        // Fortify's boot() reads the flag. Every register() runs before every boot(), so both land
        // first either way.
        $this->configureFortify();

        Passkeys::usePasskeyModel(Passkey::class);

        // Fortify mounts the browser passkey routes against the vendor controller class directly.
        // Binding that class to Auth Kit's subclass preserves the route actions while authorizing
        // deletion against the passkey's full polymorphic owner instead of its numeric id alone.
        $this->app->bind(
            PasskeyRegistrationController::class,
            \Simtabi\Laranail\AuthKit\Http\Controllers\PasskeyRegistrationController::class,
        );

        // The vendor compares a passkey's owner by id alone, at sign-in and at confirmation.
        $this->app->bind(
            PasskeyLoginController::class,
            \Simtabi\Laranail\AuthKit\Http\Controllers\PasskeyLoginController::class,
        );
        $this->app->bind(VerifyPasskey::class, static fn (): Actions\VerifyOwnedPasskey => new Actions\VerifyOwnedPasskey);

        $this->app->singleton(Services\Turnstile::class, function (): Services\Turnstile {
            return new Services\Turnstile(
                url: (string) config(key: 'laranail.authkit.turnstile.url'),
                secretKey: (string) config(key: 'laranail.authkit.turnstile.secret_key'),
                http: $this->app->make(Factory::class),
            );
        });
        $this->app->singleton(Services\TwoFactorAuthentication::class);
        // Declarations made once while the application boots, not per-request state.
        $this->app->singleton(\Simtabi\Laranail\AuthKit\Support\Signup::class);
        $this->app->singleton(\Simtabi\Laranail\AuthKit\Support\Onboarding::class);
        $this->app->singleton(\Simtabi\Laranail\AuthKit\Support\AccountData::class);

        $this->app->bind(abstract: Contracts\AttemptEmailPasswordLoginInterface::class, concrete: Actions\AttemptEmailPasswordLogin::class);
        $this->app->bind(abstract: Contracts\CheckEmailExistsInterface::class, concrete: Actions\CheckEmailExists::class);
        $this->app->bind(abstract: Contracts\FindUserByEmailInterface::class, concrete: Actions\FindUserByEmail::class);
        $this->app->bind(abstract: Contracts\LoginUserInterface::class, concrete: Actions\LoginUser::class);
        $this->app->bind(abstract: Contracts\IdentityLinkingInterface::class, concrete: Services\IdentityLinking::class);
        $this->app->bind(Contracts\DeleteUserInterface::class, Actions\DeleteUser::class);
        $this->app->bind(Contracts\ClaimAccountInterface::class, Actions\ClaimAccount::class);
        $this->app->bind(Contracts\RegistrationPolicyInterface::class, Services\RegistrationPolicy::class);
        $this->app->bind(Contracts\AccountStatusInterface::class, Services\AccountStatus::class);
        $this->app->bind(Contracts\ChosenPasswordsInterface::class, Services\ChosenPasswords::class);

        // Laravel's own breach verifier only: one an application bound itself is left as it is.
        $this->app->extend(
            UncompromisedVerifier::class,
            static fn (UncompromisedVerifier $verifier, Application $app): UncompromisedVerifier => $verifier::class === NotPwnedVerifier::class
                ? new ReportingPwnedVerifier($app->make(HttpFactory::class), $app)
                : $verifier,
        );
        $this->app->bind(Contracts\PasswordHistoryInterface::class, Services\PasswordHistory::class);
        $this->app->bind(Contracts\UsernameHistoryInterface::class, Services\UsernameHistory::class);
        $this->app->bind(Contracts\SecurityQuestionsInterface::class, Services\SecurityQuestions::class);
        $this->app->bind(Contracts\StartPasswordlessLoginInterface::class, Actions\StartPasswordlessLogin::class);
        $this->app->bind(Contracts\CompletePasswordlessLoginInterface::class, Actions\CompletePasswordlessLogin::class);
        $this->app->bind(Contracts\VerifyPasswordlessCodeInterface::class, Actions\CompletePasswordlessLogin::class);
        $this->app->bind(abstract: Contracts\LogoutUserInterface::class, concrete: Actions\LogoutUser::class);
        $this->app->bind(abstract: Contracts\IssueTokenForUserInterface::class, concrete: Actions\IssueTokenForUser::class);
        $this->app->singleton(Contracts\TokenIssuerRegistryInterface::class, function (): Services\TokenIssuerRegistry {
            $registry = $this->app->make(Services\TokenIssuerRegistry::class);
            $registry->register('sanctum', app(Actions\SanctumTokenIssuer::class));

            return $registry;
        });
        // A singleton because registrations accumulate: every sub-package that contributes a
        // provider does so against the same instance, and a fresh one per resolution would drop
        // whatever registered before it.
        $this->app->singleton(abstract: Contracts\IdentityProviderRegistryInterface::class, concrete: Services\IdentityProviderRegistry::class);
        // The code channels accumulate the same way, so the registry is a singleton for the same
        // reason. Mail is registered here; anything else is the application's or a sibling's to add.
        $this->app->singleton(Contracts\OneTimeCodeChannelRegistryInterface::class, function (): Services\OneTimeCodeChannelRegistry {
            $registry = $this->app->make(Services\OneTimeCodeChannelRegistry::class);
            $registry->register('mail', $this->app->make(Channels\MailOneTimeCodeChannel::class));

            return $registry;
        });
        // One interface per service, bound to the shipped class: an application replaces or
        // decorates any of them with `$app->extend()`. Bound to the class name rather than built
        // here, so each resolves through the class's own binding and keeps its lifetime: a
        // singleton stays one, and the per-request risk assessor stays scoped.
        $this->app->bind(Contracts\AccountLockoutInterface::class, Services\AccountLockout::class);
        $this->app->bind(Contracts\BrowserSessionsInterface::class, Services\BrowserSessionService::class);
        $this->app->bind(Contracts\EmailChangeInterface::class, Services\EmailChange::class);
        $this->app->bind(Contracts\EmailAvailabilityInterface::class, Services\EmailAvailability::class);
        $this->app->bind(Contracts\LoginRiskAssessorInterface::class, Services\LoginRiskAssessor::class);
        $this->app->bind(Contracts\OneTimeCodeLimitsInterface::class, Services\OneTimeCodeLimits::class);
        $this->app->bind(Contracts\OneTimeCodesInterface::class, Services\OneTimeCodes::class);
        $this->app->bind(Contracts\SecurityNoticesInterface::class, Services\SecurityNotices::class);
        $this->app->bind(Contracts\TurnstileInterface::class, Services\Turnstile::class);
        $this->app->bind(Contracts\TwoFactorAuthenticationInterface::class, Services\TwoFactorAuthentication::class);
        $this->app->bind(Contracts\TwoFactorChallengesInterface::class, Services\TwoFactorChallenges::class);
        $this->app->bind(Contracts\UserValidationInterface::class, Services\UserValidationService::class);
        $this->app->bind(Contracts\UserPresenterInterface::class, Services\UserPresenter::class);
        $this->app->bind(Contracts\PasswordConfirmationsInterface::class, Services\PasswordConfirmations::class);
        $this->app->bind(Contracts\PasskeyCeremoniesInterface::class, Services\PasskeyCeremonies::class);
        $this->app->bind(Contracts\SessionStatesInterface::class, Services\SessionStates::class);
        $this->app->bind(Contracts\TokenContinuityInterface::class, Services\TokenContinuity::class);
        $this->app->bind(Contracts\AuthKitSettingsInterface::class, Services\AuthKitSettings::class);
        $this->app->bind(Contracts\PasswordNormalizerInterface::class, Services\PasswordNormalizer::class);
        $this->app->bind(Contracts\PasswordChangeRequirementsInterface::class, Services\PasswordChangeRequirements::class);
        // Fortify resolves both from the container, so the browser sign-in and confirmation
        // check passwords as authkit's own paths do. Each defers to Fortify's own class while
        // authkit's password options are off, or while the application set Fortify's callback.
        $this->app->bind(AttemptToAuthenticate::class, Actions\Fortify\AttemptToAuthenticate::class);
        $this->app->bind(ConfirmPassword::class, Actions\Fortify\ConfirmPassword::class);
        // Chosen per resolve from `settings.store`, so the value an application's config sets is the
        // one used. An unknown name throws rather than falling back to the config file unnoticed.
        $this->app->bind(Contracts\SettingsStoreInterface::class, static function (Application $app): Contracts\SettingsStoreInterface {
            $store = $app->make(ConfigRepository::class)->get('laranail.authkit.settings.store', 'config');

            return match ($store) {
                'config'            => new Services\NullSettingsStore,
                'laranail-settings' => new Services\LaranailSettingsStore($app, $app->make(ConfigRepository::class)),
                default             => throw new InvalidArgumentException(sprintf(
                    "laranail.authkit.settings.store must be 'config' or 'laranail-settings', got %s. Bind SettingsStoreInterface to use another store.",
                    var_export($store, true),
                )),
            };
        });

        $this->app->bind(abstract: Contracts\ListBrowserSessionsInterface::class, concrete: Actions\ListBrowserSessions::class);
        $this->app->bind(abstract: Contracts\LogoutOtherBrowserSessionsInterface::class, concrete: Actions\LogoutOtherBrowserSessions::class);

        // Scoped, not a singleton: it is rebuilt per request, so a long-running worker never
        // carries one request's resolved check list into the next.
        $this->app->scoped(Services\LoginRiskAssessor::class, function ($app): Services\LoginRiskAssessor {
            // The checks are resolved here rather than inside the service, so the service holds
            // no container and a test can hand it exactly the checks under test.
            $checks = [];
            foreach ((array) $app->make(ConfigRepository::class)->get('laranail.authkit.suspicious_login.checks', []) as $check) {
                $checks[] = $app->make($check);
            }

            return new Services\LoginRiskAssessor(
                $app->make(DatabaseManager::class),
                $app->make(ConfigRepository::class),
                $app->make(EventDispatcher::class),
                $app->make(Dispatcher::class),
                $app->make(Contracts\AccountLockoutInterface::class),
                $checks,
                $app->make(AccountKey::class),
            );
        });
    }

    public function packageBooted(): void
    {
        // From here on AuthKit::configure() is too late to honour.
        $this->app->instance(AuthKitBuilder::BOOTED, true);

        // Behind `password.confirm`, and behind any route naming the framework's class: a
        // confirmation another guard or account gave does not count.
        $this->app->bind(RequirePassword::class, static function ($app): RequireOwnPasswordConfirmation {
            $timeout = $app->make(ConfigRepository::class)->get('auth.password_timeout');

            return new RequireOwnPasswordConfirmation(
                $app->make(ResponseFactory::class),
                $app->make(UrlGenerator::class),
                $app->make(PasswordConfirmationStamp::class),
                is_numeric($timeout) ? (int) $timeout : null,
            );
        });

        $this->registerRateLimiters();
        $this->loadPackageMigrations();
        $this->registerVerificationNotification();
        $this->keepEmailLinkRoutes();
        $this->registerMigrationGuard();

        // Passkeys, social providers and pending browser MFA may call a session guard directly.
        // Reject those sign-ins too, undoing the guard's staged session/remember-cookie changes.
        $this->app->make(EventDispatcher::class)->listen(Login::class, function (Login $event): void {
            $lockout = $this->app->make(Contracts\AccountLockoutInterface::class);
            $remaining = $lockout->retryAfter($event->user, $event->guard);
            if ($remaining === 0) {
                return;
            }
            $guard = $this->app->make(AuthFactory::class)->guard($event->guard);
            if ($guard instanceof StatefulGuard) {
                if (method_exists($guard, 'logoutCurrentDevice')) {
                    $guard->logoutCurrentDevice();
                } else {
                    $guard->logout();
                }
            }
            $this->app->make(EventDispatcher::class)->dispatch(new AuthenticationFailed($event->guard, 'locked'));
            throw $lockout->lockedException($remaining);
        });

        // Registered after the lockout listener above, which throws for a locked account, so a
        // rejected sign-in is never recorded as a successful one.
        $this->app->make(EventDispatcher::class)->listen(Login::class, function (Login $event): void {
            $this->recordLoginRisk($event->user, $event->guard, successful: true);
        });

        // A browser sign-in makes room under `sessions.max_per_account` by ending the account's
        // least recently active browsers. Tokens are capped where they are issued.
        $this->app->make(EventDispatcher::class)->listen(Login::class, function (Login $event): void {
            $request = $this->app->make(Request::class);
            $sessions = $this->app->make(Contracts\SessionStatesInterface::class);
            // A browser's lock and lifetime start afresh at every sign-in.
            $sessions->signedIn($request, $event->guard);
            $this->stampSession($request, $event->user, $event->guard);
            // Name the owner population in the session payload, so browser-session queries distinguish
            // models/guards sharing a numeric id without changing the framework's sessions schema.
            $this->app->make(SessionOwner::class)->remember($request, $event->user, $event->guard);
            $sessions->enforceBrowserSessionCap($event->user);
        });

        // Fortify's endpoint and EmailVerificationRequest::fulfill() both raise Verified, so
        // relaying it once gives a listener one event to watch whichever of them ran. Writing the
        // column does not raise it (markEmailAsVerified() only saves), so an application proving
        // an address that way dispatches Verified itself -- which this relay then carries.
        $this->app->make(EventDispatcher::class)->listen(Verified::class, function (Verified $event): void {
            // The event's user is a MustVerifyEmail, which says nothing about identifiers: the
            // contract declares four address methods and no key. Read it the way Support\AccountKey
            // reads an account, and relay nothing for a user that can name neither -- an event
            // whose userId was an empty string would be worse than no event.
            $user = $event->user;
            $id = match (true) {
                $user instanceof Model           => $user->getKey(),
                $user instanceof Authenticatable => $user->getAuthIdentifier(),
                default                          => null,
            };

            if ($id === null || $id === '') {
                return;
            }

            $this->app->make(EventDispatcher::class)->dispatch(new EmailConfirmed(
                $user::class,
                (string) $id,
                CarbonImmutable::now()->toIso8601String(),
            ));
        });

        // A write to a policy value in laranail/settings is announced as a PolicySettingChanged, for
        // an audit log. Named by string: the package is suggested, and an event that never fires
        // costs nothing.
        foreach (['Simtabi\\Laranail\\Settings\\Events\\SettingSaved', 'Simtabi\\Laranail\\Settings\\Events\\SettingForgotten'] as $settingEvent) {
            $this->app->make(EventDispatcher::class)->listen($settingEvent, function (object $event): void {
                $this->relayPolicySettingChange($event);
            });
        }

        $this->app->make(EventDispatcher::class)->listen(Failed::class, function (Failed $event): void {
            // The event's $credentials carries the submitted password. Only the resolved user
            // and the guard are passed on; that payload is read nowhere. An unknown identifier
            // leaves $user null and there is no account to attribute the failure to.
            if ($event->user !== null) {
                $this->recordLoginRisk($event->user, $event->guard, successful: false);
            }
        });

        // Tells an account's holder when a way of signing in to it changes. Each listener is
        // resolved when its event fires, and the switch is read then too, not here.
        $this->app->make(EventDispatcher::class)->subscribe(SendSecurityNotices::class);

        $this->loadTranslationsFrom($this->packagePath('lang'), 'laranail/authkit');

        // The REST API ships with the core, so an API-only or Filament consumer that installs
        // this package alone gets it. A frontend package that would rather mount its own sets
        // laranail.authkit.api.enabled to false.
        $this->loadRoutesFrom($this->packagePath('routes/api.php'));

        // Laravel's own auth.session checks only the default guard, so a second guard's browser
        // and a token request beside a browser session survive a password change. Push this
        // package's all-session-guards check onto the web group once the application has assembled
        // it, leaving guest and API routes alone (there is no session or no signed-in user there).
        $this->app->booted(function (): void {
            $router = $this->app->make('router');

            if (! $router->hasMiddlewareGroup('web')) {
                return;
            }

            $router->pushMiddlewareToGroup('web', AuthenticateSessions::class);

            // Ahead of SubstituteBindings, which puts it ahead of the route's `auth` too: Laravel
            // sorts `auth` to just before the bindings.
            $group = $router->getMiddlewareGroups()['web'];

            if (! in_array(EndOverAgeSessions::class, $group, true)) {
                $at = array_search(SubstituteBindings::class, $group, true);
                array_splice($group, $at === false ? count($group) : (int) $at, 0, [EndOverAgeSessions::class]);
                $router->middlewareGroup('web', $group);
            }

            $router->pushMiddlewareToGroup('web', StampPasswordConfirmation::class);
        });

        $router = $this->app->make('router');

        $router->aliasMiddleware(\Simtabi\Laranail\AuthKit\Http\Middleware\RequireOnboarding::ALIAS, \Simtabi\Laranail\AuthKit\Http\Middleware\RequireOnboarding::class);
        $router->aliasMiddleware(
            self::TWO_FACTOR_MIDDLEWARE,
            RequireTwoFactorAuthentication::class,
        );

        $router->aliasMiddleware(
            self::UNLOCKED_MIDDLEWARE,
            RequireUnlockedSession::class,
        );

        $router->aliasMiddleware(
            self::ACTIVE_ACCOUNT_MIDDLEWARE,
            RequireActiveAccount::class,
        );

        $router->aliasMiddleware(
            self::PASSWORD_CONFIRMED_MIDDLEWARE,
            RequirePasswordConfirmation::class,
        );

        $router->aliasMiddleware(
            self::AUTHORIZE_MIDDLEWARE,
            AuthorizeForGuard::class,
        );

        $router->aliasMiddleware(
            self::PASSWORD_CHANGE_MIDDLEWARE,
            RequirePasswordChange::class,
        );

        $router->aliasMiddleware(
            self::TOKEN_ABILITY_MIDDLEWARE,
            RequireTokenAbility::class,
        );

        // Deprecated bare alias, kept so routes written against it keep enforcing two-factor.
        // It logs once per process naming the scoped alias above.
        $router->aliasMiddleware(
            DeprecatedTwoFactorAlias::ALIAS,
            DeprecatedTwoFactorAlias::class,
        );

    }

    /**
     * Let `php artisan migrate` create every table this package needs, with nothing published.
     *
     * A published copy keeps the shipped file name, and the migrator keys migrations by name, so an
     * application that already published and ran these sees each as done and nothing runs twice.
     */
    /**
     * Render the framework's verification mail through `verification.notification`.
     *
     * `toMailUsing()` hands the callback the signed URL the framework built, so the notification
     * never assembles a path and the proof keeps its signature, its expiry and its binding to the
     * account and the address. `null` leaves Laravel's own wording in place.
     *
     * A class that is not a notification is refused here, at boot, rather than at the moment
     * somebody is waiting for the mail: a typo in a config key must not turn into a 500 on the one
     * request that was asking for a proof.
     */
    /**
     * Fill in `rollback.environments` where an application's own `rollback` block replaced the package's.
     *
     * `mergeConfigFrom` is shallow: an application that published `config/laranail/authkit.php` before this
     * key existed has a `rollback` array that replaces ours whole. The guard would then read no list and use
     * laranail/package-tools' wider default (`ci`, `e2e`, `sandbox`, `ephemeral` ...), silently permitting a
     * rollback of authentication data in environments this package has always refused. The application's
     * own list, when it has one, is left alone.
     */
    private function keepRollbackEnvironments(): void
    {
        $config = $this->app->make(ConfigRepository::class);

        if (is_array($config->get('laranail.authkit.rollback.environments'))) {
            return;
        }

        /** @var array{rollback: array{environments: list<string>}} $defaults */
        $defaults = require $this->packagePath('config/laranail/authkit.php');

        $config->set('laranail.authkit.rollback.environments', $defaults['rollback']['environments']);
    }

    /**
     * Refuse the rollback of authkit's migrations where rebuilding the schema is not the normal workflow.
     *
     * The listener runs before each `down()`, so the migrations carry no guard code. It covers a migration
     * under this package's own `database/migrations`, and one the application published out of it as long
     * as that copy carries `#[Destructive]` -- which is why every destructive migration here does.
     */
    private function registerMigrationGuard(): void
    {
        $this->app->make(EventDispatcher::class)->listen(MigrationStarted::class, [new GuardMigrations(
            migrationsPath: $this->packagePath('database/migrations'),
            guard: MigrationGuards::forOperation(...),
            defaultConsequence: 'laranail/authkit::guard.consequences.default',
        ), 'handle']);
    }

    /** What a browser session is compared against on later requests, written as it signs in. */
    private function stampSession(Request $request, Authenticatable $user, string $name): void
    {
        $guard = $this->app->make(AuthFactory::class)->guard($name);

        if (! $request->hasSession() || ! $guard instanceof SessionGuard) {
            return;
        }

        $this->app->make(SessionRevocations::class)->stamp($request->session(), $name, $user);

        // The guard stores no hash for an account with no password, so the first password set
        // later would be adopted by this session rather than end it.
        if ((string) $user->getAuthPassword() === '') {
            $request->session()->put('password_hash_' . $name, $guard->hashPasswordForCookie(''));
        }
    }

    private function registerVerificationNotification(): void
    {
        $notification = $this->app->make(ConfigRepository::class)->get('laranail.authkit.verification.notification');

        if ($notification === null || $notification === '') {
            // Cleared, not skipped. `VerifyEmail::$toMailCallback` is a process-wide static that
            // nothing resets, so returning early would leave whatever an earlier boot installed in
            // place -- which in a queue worker, under Octane, or in a test suite means the setting
            // reads as ignored. Measured 2026-12-11: the case asserting Laravel's own wording
            // failed for exactly that reason until this branch cleared the callback.
            // The parameter is untyped at run time and only its docblock names a Closure, so null
            // is accepted; it is also the only way back to the framework's own mail, since the
            // static it sets has no other reset. The ignore's reason must fit one line.
            // @phpstan-ignore argument.type (null clears a static the framework never resets)
            VerifyEmail::toMailUsing(null);

            return;
        }

        if (! is_string($notification) || ! is_a($notification, Contracts\VerificationMailInterface::class, allow_string: true)) {
            throw new InvalidArgumentException(sprintf(
                'laranail.authkit.verification.notification must name a class implementing %s, or be null. Given: %s.',
                Contracts\VerificationMailInterface::class,
                is_string($notification) ? $notification : get_debug_type($notification),
            ));
        }

        VerifyEmail::toMailUsing(
            static fn (object $notifiable, string $url): MailMessage => new $notification($url)->toMail($notifiable),
        );
    }

    private function loadPackageMigrations(): void
    {
        if (! (bool) $this->app->make(ConfigRepository::class)->get('laranail.authkit.run_migrations', true)) {
            return;
        }

        $this->loadMigrationsFrom([
            $this->packagePath('database/migrations/tables'),
            $this->packagePath('database/migrations/two-factor'),
            $this->packagePath('database/migrations/two-factor-upgrade'),
            $this->packagePath('database/migrations/security-questions'),
            $this->packagePath('database/migrations/accountable-upgrade'),
            $this->packagePath('database/migrations/tokens'),
        ]);
    }

    /**
     * Named limiters for the code endpoints, each with its own key.
     *
     * **A bare `throttle:5,1` on a route does not limit that route.** For a guest,
     * `ThrottleRequests::resolveRequestSignature()` is `sha1($route->getDomain() . '|' . $ip)` --
     * read in the installed framework, 13.44.1 -- with no route and no limit in it. So every guest
     * route in the group shares one counter, and a route that stacks its own `throttle` on the
     * group's spends two hits per request against that shared budget.
     *
     * Measured while writing this commit's limiter tests, on `POST /two-factor/challenge` with
     * `api` + `throttle:60,1` + `throttle:5,1`: the second code attempt answered 429. A user who
     * mistypes a code once could not retry for a minute, and the per-account budget this commit
     * adds could never be reached, so the guard for it could not pass. The `throttle:5,1` had been
     * there since the endpoint shipped and read as a sensible limit the whole time.
     *
     * `by()` sets the key explicitly, so these counters collide with nothing -- not with each
     * other, and not with the group's.
     */
    /**
     * One named limiter per throttled endpoint, each with its own counter and its own setting.
     *
     * Names are vendor-scoped, because the limiter registry is a flat map an application and other
     * packages write to as well. An application changes a budget in `laranail.authkit.throttles`,
     * or replaces a limiter outright by registering the same name from its own provider, which
     * boots after this one.
     */
    private function registerRateLimiters(): void
    {
        $limiter = $this->app->make(RateLimiter::class);

        $limiter->for('laranail-authkit-register', $this->endpointLimit('register', 10, 1));
        $limiter->for('laranail-authkit-login', $this->endpointLimit('login', 10, 1));
        $limiter->for('laranail-authkit-password-email', $this->endpointLimit('password_email', 10, 1));
        $limiter->for('laranail-authkit-password-reset', $this->endpointLimit('password_reset', 10, 1));
        $limiter->for('laranail-authkit-verification-send', $this->endpointLimit('verification_send', 6, 1));
        $limiter->for('laranail-authkit-verification-verify', $this->endpointLimit('verification_verify', 6, 1));
        $limiter->for('laranail-authkit-two-factor-management', $this->endpointLimit('two_factor_management', 10, 1));
        $limiter->for('laranail-authkit-account-deletion', $this->endpointLimit('account_deletion', 6, 1));
        // Shared by the email-change routes and the profile update, which can change the address too.
        $limiter->for('laranail-authkit-email-change', $this->endpointLimit('email_change', 6, 1));
        $limiter->for('laranail-authkit-password-confirmation', $this->endpointLimit('password_confirmation', 6, 1));
        $limiter->for('laranail-authkit-token-management', $this->endpointLimit('token_management', 10, 1));
        $limiter->for('laranail-authkit-session-management', $this->endpointLimit('session_management', 6, 1));
        $limiter->for('laranail-authkit-passkey-login', $this->endpointLimit('passkey_login', 10, 1));
        $limiter->for('laranail-authkit-passkey-management', $this->endpointLimit('passkey_management', 10, 1));
        $limiter->for('laranail-authkit-session-lock', $this->endpointLimit('session_lock', 6, 1));

        $twoFactorChallenge = fn (Request $request) => Limit::perMinute(
            max(1, (int) $this->app->make(ConfigRepository::class)->get('laranail.authkit.two_factor.challenge_attempts_per_minute', 10)),
        )->by('authkit:2fa-challenge:' . $request->ip());

        // Keyed on the account, so one user cannot spend another's allowance behind a shared IP --
        // and falling back to the address only when there is no authenticated user.
        $passwordless = fn (Request $request) => Limit::perMinute(
            max(1, (int) $this->app->make(ConfigRepository::class)->get('laranail.authkit.passwordless.attempts_per_minute', 5)),
        )->by('authkit:passwordless:' . $request->ip());

        $oneTimeCodeSend = fn (Request $request) => Limit::perMinute(
            max(1, (int) $this->app->make(ConfigRepository::class)->get('laranail.authkit.one_time_code.sends_per_minute', 5)),
        )->by('authkit:code-send:' . $this->rateLimitSubject($request));

        $limiter->for('laranail-authkit-two-factor-challenge', $this->forwardingLimit($limiter, 'authkit-two-factor-challenge', $twoFactorChallenge));
        $limiter->for('laranail-authkit-passwordless', $this->forwardingLimit($limiter, 'authkit-passwordless', $passwordless));
        $limiter->for('laranail-authkit-one-time-code-send', $this->forwardingLimit($limiter, 'authkit-one-time-code-send', $oneTimeCodeSend));

        // @deprecated since the next release; removable at 1.0. The names these three limiters had
        // before they were vendor-scoped. Still registered, so code that reads them works, and an
        // application that replaced one keeps its replacement: see forwardingLimit().
        $limiter->for('authkit-two-factor-challenge', $twoFactorChallenge);
        $limiter->for('authkit-passwordless', $passwordless);
        $limiter->for('authkit-one-time-code-send', $oneTimeCodeSend);
    }

    /** The signed-in account, named with its guard so two guards' account 1 do not share a budget. */
    private function rateLimitSubject(Request $request): string
    {
        $user = $request->user();

        if ($user === null) {
            return (string) $request->ip();
        }

        return $this->app->make(AccountKey::class)->for($user, $this->app->make(CurrentGuard::class)->name());
    }

    /**
     * A budget from `laranail.authkit.throttles.<endpoint>`, read per request.
     *
     * Keyed on the signed-in account, or the client address for a guest, as Laravel's own
     * `throttle:<n>,<m>` keys it; the limiter's name keeps each endpoint's counter apart.
     */
    private function endpointLimit(string $endpoint, int $maxAttempts, int $decayMinutes): Closure
    {
        return function (Request $request) use ($endpoint, $maxAttempts, $decayMinutes): Limit {
            $budget = $this->app->make(Contracts\AuthKitSettingsInterface::class)->throttle($endpoint, $maxAttempts, $decayMinutes);

            return Limit::perMinutes($budget['decay_minutes'], $budget['max_attempts'])
                ->by($this->rateLimitSubject($request));
        };
    }

    /**
     * Announce a laranail/settings write that changed a policy value this package reads.
     *
     * Only while `settings.store` reads from laranail/settings, and only for a key the package
     * would read: a policy setting, or the budget of a throttle the config lists.
     */
    private function relayPolicySettingChange(object $event): void
    {
        $config = $this->app->make(ConfigRepository::class);
        $key = property_exists($event, 'key') && is_string($event->key) ? $event->key : '';
        $prefix = Services\LaranailSettingsStore::prefix($config) . '.';

        if ($config->get('laranail.authkit.settings.store') !== 'laranail-settings' || ! str_starts_with($key, $prefix)) {
            return;
        }

        $path = substr($key, strlen($prefix));
        $throttle = preg_match('/^throttles\.([a-z0-9_]+)\.(?:max_attempts|decay_minutes)$/', $path, $match) === 1
            && is_array($config->get('laranail.authkit.throttles.' . $match[1]));

        if (PolicySetting::tryFrom($path) === null && ! $throttle) {
            return;
        }

        $scope = property_exists($event, 'scope') && is_string($event->scope) ? $event->scope : '';
        $this->app->make(EventDispatcher::class)->dispatch(new PolicySettingChanged($path, $scope));
    }

    /**
     * The renamed limiter, deferring to its old name where an application replaced that one.
     *
     * An application that re-registered `authkit-passwordless` to change its budget did so from a
     * provider that boots after this one. Its closure is then what the old name holds, and the
     * routes, which now name the vendor-scoped limiter, still apply it.
     */
    private function forwardingLimit(RateLimiter $limiter, string $deprecatedName, Closure $shipped): Closure
    {
        return static function (Request $request) use ($limiter, $deprecatedName, $shipped): mixed {
            $registered = $limiter->limiter($deprecatedName);

            return $registered !== null && $registered !== $shipped ? $registered($request) : $shipped($request);
        };
    }

    /**
     * Request context is read here, in the provider, so the service takes the address and the
     * client string as arguments and stays free of globals and testable without a request.
     */
    private function recordLoginRisk(Authenticatable $user, ?string $guard, bool $successful): void
    {
        $assessor = $this->app->make(Contracts\LoginRiskAssessorInterface::class);

        if (! $assessor->enabled()) {
            return;
        }

        $request = $this->app->make(Request::class);

        $assessor->record(
            $user,
            $guard ?? (string) $this->app->make(ConfigRepository::class)->get('laranail.authkit.guard', 'web'),
            $request->ip(),
            $request->userAgent(),
            $successful,
        );
    }

    /**
     * The pages the framework's mails and redirects name, which `Fortify::ignoreRoutes()` removed.
     *
     * The verification mail builds its link from `verification.verify`, so without it registration
     * answered 500. Only these GET routes return: none of them takes a credential. After boot, so
     * a route an application or `laranail/authkit-preset` already registered under the name wins.
     */
    private function keepEmailLinkRoutes(): void
    {
        $this->app->booted(function (): void {
            if ($this->app->routesAreCached()) {
                return;
            }

            $config = $this->app->make(ConfigRepository::class);
            $router = $this->app->make(Router::class);
            $views = (bool) $config->get('fortify.views');
            $guard = (string) $config->get('fortify.guard');
            $auth = $config->get('fortify.auth_middleware', 'auth') . ':' . $guard;
            $verifies = Features::enabled(Features::emailVerification());

            $taken = [];
            foreach ($router->getRoutes()->getRoutes() as $route) {
                $name = (string) $route->getName();

                if ($name !== '' && ! str_starts_with($name, AuthKit::apiRouteNamePrefix())) {
                    foreach (['verification.verify', 'verification.notice', 'password.reset'] as $wanted) {
                        if ($name === $wanted || str_ends_with($name, '.' . $wanted)) {
                            $taken[$wanted] = true;
                        }
                    }
                }
            }

            $router->group(['middleware' => $config->get('fortify.middleware', ['web'])], static function () use ($router, $taken, $views, $guard, $auth, $verifies, $config): void {
                if ($verifies && ! isset($taken['verification.verify'])) {
                    $router->get(RoutePath::for('verification.verify', '/email/verify/{id}/{hash}'), [VerifyEmailController::class, '__invoke'])
                        ->middleware([$auth, 'signed', 'throttle:' . $config->get('fortify.limiters.verification', '6,1')])
                        ->name('verification.verify');
                }

                if ($views && $verifies && ! isset($taken['verification.notice'])) {
                    $router->get(RoutePath::for('verification.notice', '/email/verify'), [EmailVerificationPromptController::class, '__invoke'])
                        ->middleware([$auth])
                        ->name('verification.notice');
                }

                if ($views && Features::enabled(Features::resetPasswords()) && ! isset($taken['password.reset'])) {
                    $router->get(RoutePath::for('password.reset', '/reset-password/{token}'), [NewPasswordController::class, 'create'])
                        ->middleware(['guest:' . $guard])
                        ->name('password.reset');
                }
            });

            $router->getRoutes()->refreshNameLookups();
        });
    }

    private function configureFortify(): void
    {
        config()->set(key: 'fortify.guard', value: config(key: 'laranail.authkit.guard', default: 'web'));
        config()->set(key: 'fortify.views', value: config(key: 'laranail.authkit.fortify.views', default: false));
        config()->set(key: 'fortify.features', value: config(key: 'laranail.authkit.fortify.features', default: []));

        // The core ships no web routes -- the preset owns the browser surface -- and Fortify's
        // root routes bypass AuthKit's two-factor challenge and durable account lockout. Stop
        // Fortify registering them here, before its boot reads the flag, as the preset does.
        // An application that wants Fortify's browser routes can still mount them explicitly.
        Fortify::ignoreRoutes();

        Fortify::createUsersUsing(callback: Actions\CreateNewUser::class);
        Fortify::updateUserProfileInformationUsing(callback: Actions\UpdateUserProfileInformation::class);
        Fortify::updateUserPasswordsUsing(callback: Actions\UpdateUserPassword::class);
        Fortify::resetUserPasswordsUsing(callback: Actions\ResetUserPassword::class);
    }
}
