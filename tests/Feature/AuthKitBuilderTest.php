<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Feature;

use Mockery;
use stdClass;
use LogicException;
use ReflectionClass;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Illuminate\Auth\GenericUser;
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\RateLimiting\Limit;
use Simtabi\Laranail\AuthKit\Enums\Table;
use Simtabi\Laranail\AuthKit\Enums\Feature;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\GuardSetup;
use Simtabi\Laranail\AuthKit\Enums\RedirectTarget;
use Simtabi\Laranail\AuthKit\Enums\SecurityChange;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Staff;
use Simtabi\Laranail\AuthKit\Enums\LoginIdentifier;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Events\ProfileUpdated;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\AuthKit\Support\AuthKitBuilder;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Partner;
use Simtabi\Laranail\AuthKit\Enums\ThrottledEndpoint;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Customer;
use Simtabi\Laranail\AuthKit\Support\IdentityProvider;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\SmsChannel;
use Simtabi\Laranail\AuthKit\Actions\SanctumTokenIssuer;
use Simtabi\Laranail\AuthKit\Contracts\TurnstileInterface;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Administrator;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;
use Simtabi\Laranail\AuthKit\Notifications\AccountSecurityChanged;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\ConfiguresAuthKitProvider;
use Simtabi\Laranail\AuthKit\Contracts\IdentityProviderRegistryInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelRegistryInterface;

/** An application declares AuthKit in one chain, from its provider's register(). */
final class AuthKitBuilderTest extends TestCase
{
    /** @var list<object> */
    public static array $seen = [];

    protected function setUp(): void
    {
        self::$seen = [];

        ConfiguresAuthKitProvider::$configure = static function (AuthKitBuilder $authkit): void {
            $authkit
                ->features(Feature::ResetPasswords, Feature::Registration)
                ->api(false)
                ->loginWith(LoginIdentifier::Email, LoginIdentifier::Username)
                ->requireTwoFactor()
                ->sessionTimeouts(idleMinutes: 15, absoluteMinutes: 600)
                ->redirectTo(RedirectTarget::AfterLogout, '/bye')
                ->redirectUsing(static fn (RedirectTarget $target): ?string => $target === RedirectTarget::AfterLogin ? '/home' : null)
                ->registrationAllowedWhen(static fn (RegistrationPath $path, ?string $email, bool $default): bool => $default && str_ends_with((string) $email, '@example.com'))
                ->accountActiveWhen(static fn (object $user, bool $default): bool => $default && ($user->suspended ?? false) === false)
                ->passwordRules(static fn (array $rules): array => [...$rules, 'ends_with:!'])
                ->limit(ThrottledEndpoint::Login, static fn (Request $request): Limit => Limit::perMinute(3)->by('custom'))
                ->on(ProfileUpdated::class, static function (ProfileUpdated $event): void {
                    self::$seen[] = $event;
                })
                ->decorate(TurnstileInterface::class, static fn (TurnstileInterface $inner): TurnstileInterface => new class($inner) implements TurnstileInterface
                {
                    public function __construct(public readonly TurnstileInterface $inner) {}

                    public function validate(string $token): bool
                    {
                        return true;
                    }
                })
                ->registersImplementation('admin', static fn (GuardSetup $admin) => $admin
                    ->model(Administrator::class)
                    ->resetTable('admin_password_reset_tokens')
                    ->rememberFor(120))
                ->registersImplementation('customer', static fn (GuardSetup $customer) => $customer->model(Customer::class))
                ->oneTimeCodeChannel(TwoFactorMethod::SMS, SmsChannel::class)
                ->identityProvider(new IdentityProvider('okta', 'Okta', true))
                ->tokenIssuer('opaque', SanctumTokenIssuer::class)
                ->passwordless(sms: true)
                ->turnstile(siteKey: 'site')
                ->suspiciousLogin(threshold: 40)
                ->table(Table::Lockouts, 'tenant_lockouts', 'testing')
                ->lockout(maxAttempts: 7, minutes: 30)
                ->securityNotices(false)
                ->logEvents('authkit')
                ->notificationsUsing(static fn (object $notifiable, object $notification): bool => ! $notification instanceof AccountSecurityChanged)
                ->when(true, static fn (AuthKitBuilder $builder) => $builder->set('registration.require_name', false));
        };

        parent::setUp();
    }

    protected function tearDown(): void
    {
        ConfiguresAuthKitProvider::$configure = null;

        parent::tearDown();
    }

    public function test_settings_reach_authkit_and_fortify(): void
    {
        $config = $this->app['config'];

        $this->assertSame(['reset-passwords', 'registration'], $config->get('laranail.authkit.fortify.features'));
        $this->assertSame(['reset-passwords', 'registration'], $config->get('fortify.features'));
        $this->assertFalse(AuthKit::apiEnabled());
        $this->assertFalse($this->app['router']->has('laranail-authkit.api.login'));
        $this->assertSame(['email', 'username'], AuthKit::loginIdentifiers());
        $this->assertTrue(AuthKit::twoFactorRequired());
        $this->assertSame(15, $config->get('laranail.authkit.sessions.idle_lock_minutes'));
        $this->assertSame(600, $config->get('laranail.authkit.sessions.absolute_lifetime_minutes'));
        $this->assertFalse(AuthKit::registrationRequiresName());
    }

    public function test_the_redirect_hook_wins_and_defers_on_null(): void
    {
        AuthKit::resolveRedirectsUsing(static fn (string $key): string => '/from-a-frontend-package');

        try {
            $this->assertSame('/home', AuthKit::afterLoginRedirect());
            $this->assertSame('/from-a-frontend-package', AuthKit::afterLogoutRedirect());
        } finally {
            AuthKit::resolveRedirectsUsing(null);
        }

        $this->assertSame('/bye', AuthKit::afterLogoutRedirect());
    }

    public function test_the_registration_and_account_hooks_narrow_the_shipped_answer(): void
    {
        $policy = $this->app->make(RegistrationPolicyInterface::class);
        $status = $this->app->make(AccountStatusInterface::class);

        $this->assertTrue($policy->allows(RegistrationPath::Password, 'jo@example.com'));
        $this->assertFalse($policy->allows(RegistrationPath::Password, 'jo@elsewhere.test'));
        $this->assertTrue($status->canSignIn(new GenericUser(['id' => 1])));
        $this->assertFalse($status->canSignIn(new GenericUser(['id' => 1, 'suspended' => true])));
    }

    public function test_password_rules_limits_events_and_decorators(): void
    {
        $this->assertContains('ends_with:!', AuthKit::passwordRules());

        $limit = ($this->app->make(RateLimiter::class)->limiter('laranail-authkit-login'))(Request::create('/'));
        $this->assertSame(3, $limit->maxAttempts);

        $this->app['events']->dispatch(ProfileUpdated::class, [(new ReflectionClass(ProfileUpdated::class))->newInstanceWithoutConstructor()]);
        $this->assertCount(1, self::$seen);

        $this->assertTrue($this->app->make(TurnstileInterface::class)->validate('anything'));
    }

    public function test_it_refuses_a_call_it_cannot_honour(): void
    {
        $this->expectException(LogicException::class);

        AuthKit::configure();
    }

    public function test_it_refuses_mistakes(): void
    {
        $builder = new AuthKitBuilder($this->app);

        foreach ([
            static fn () => $builder->set('sessions.idle_lock_minuets', 5),
            static fn () => $builder->set('login.field', static fn (): string => 'email'),
            static fn () => $builder->replace(stdClass::class, stdClass::class),
            static fn () => $builder->decorate(stdClass::class, static fn (object $inner): object => $inner),
            static fn () => $builder->on('No\\Such\\Event', static function (): void {}),
        ] as $mistake) {
            try {
                $mistake();
                $this->fail('A mistake was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function test_the_enums_name_everything_the_package_ships(): void
    {
        $config = require dirname(__DIR__, 2) . '/config/laranail/authkit.php';

        $this->assertSame(array_keys($config['throttles']), array_column(ThrottledEndpoint::cases(), 'value'));
        $this->assertSame([], array_diff($config['fortify']['features'], array_column(Feature::cases(), 'value')));
        $this->assertSame(
            [\Laravel\Fortify\Features::registration(), \Laravel\Fortify\Features::resetPasswords(), \Laravel\Fortify\Features::emailVerification(), AuthKit::SOCIAL_LOGIN],
            [Feature::Registration->value, Feature::ResetPasswords->value, Feature::EmailVerification->value, Feature::SocialLogin->value],
        );

        foreach (ThrottledEndpoint::cases() as $endpoint) {
            $this->assertNotNull($this->app->make(RateLimiter::class)->limiter($endpoint->limiter()), $endpoint->value);
        }
    }

    public function test_it_adds_a_guard_with_its_own_reset_table(): void
    {
        $config = $this->app['config'];

        $this->assertSame(['driver' => 'session', 'provider' => 'admins', 'remember' => 120], $config->get('auth.guards.admin'));
        $this->assertSame(['driver' => 'eloquent', 'model' => Administrator::class], $config->get('auth.providers.admins'));
        $this->assertSame('admin_password_reset_tokens', $config->get('auth.passwords.admins.table'));
        $this->assertSame(['driver' => 'session', 'provider' => 'customers'], $config->get('auth.guards.customer'));
        $this->assertNull($config->get('auth.passwords.customers'));
    }

    public function test_it_renames_tables_and_sets_the_lockout(): void
    {
        $config = $this->app['config'];

        $this->assertSame('tenant_lockouts', $config->get('laranail.authkit.lockout.table'));
        $this->assertSame('testing', $config->get('laranail.authkit.lockout.connection'));
        $this->assertSame(7, $config->get('laranail.authkit.lockout.max_attempts'));
        $this->assertSame(30, $config->get('laranail.authkit.lockout.duration_minutes'));
        $this->assertFalse($config->get('laranail.authkit.security_notices.enabled'));
    }

    public function test_it_logs_authkit_events_without_their_payload(): void
    {
        $log = Mockery::mock(\Psr\Log\LoggerInterface::class);
        $log->shouldReceive('info')->once()->with('authkit.ProfileUpdated', ['userType' => 'user', 'userId' => '5']);
        $this->app['log']->extend('spy', static fn () => $log);
        $this->app['config']->set('logging.channels.authkit', ['driver' => 'spy']);

        $this->app['events']->dispatch(new ProfileUpdated('user', '5'));
    }

    public function test_the_application_can_stop_an_authkit_notification(): void
    {
        \Illuminate\Support\Facades\Event::fake([\Illuminate\Notifications\Events\NotificationSent::class]);
        $notifiable = (new \Illuminate\Notifications\AnonymousNotifiable)->route('mail', 'jo@example.com');
        \Illuminate\Support\Facades\Mail::fake();

        $this->app->make(\Illuminate\Contracts\Notifications\Dispatcher::class)
            ->sendNow([$notifiable], new AccountSecurityChanged(SecurityChange::PASSWORD_CHANGED));

        \Illuminate\Support\Facades\Event::assertNotDispatched(\Illuminate\Notifications\Events\NotificationSent::class);
    }

    public function test_it_refuses_a_guard_that_would_share_reset_tokens_or_accounts(): void
    {
        $builder = new AuthKitBuilder($this->app);
        $before = $this->app['config']->get('auth');

        foreach ([
            static fn () => $builder->registersImplementation('staff', static fn (GuardSetup $g) => $g->model(Staff::class)->resetTable('admin_password_reset_tokens')),
            static fn () => $builder->registersImplementation('staff', static fn (GuardSetup $g) => $g->model(Administrator::class)),
            static fn () => $builder->registersImplementation('staff', static fn (GuardSetup $g) => $g),
            static fn () => $builder->registersImplementation('staff', static fn (GuardSetup $g) => $g->model(stdClass::class)),
            static fn () => $builder->registersImplementation('web', static fn (GuardSetup $g) => $g->model(Staff::class)),
            static fn () => $builder->guard('no-such-guard'),
            static fn () => $builder->table(Table::TwoFactor, 'people', 'testing'),
        ] as $mistake) {
            try {
                $mistake();
                $this->fail('A mistake was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        $this->assertSame($before, $this->app['config']->get('auth'), 'A refused guard left config behind.');
    }

    public function test_one_call_can_make_a_guard_the_primary_one(): void
    {
        (new AuthKitBuilder($this->app))->registersImplementation('admin', static fn (GuardSetup $admin) => $admin->primary());

        $this->assertSame('admin', $this->app['config']->get('fortify.guard'));
        $this->assertSame('admin', AuthKit::guard());
    }

    public function test_it_registers_channels_providers_and_issuers(): void
    {
        $this->assertInstanceOf(SmsChannel::class, $this->app->make(OneTimeCodeChannelRegistryInterface::class)->get('sms'));
        $this->assertTrue($this->app->make(IdentityProviderRegistryInterface::class)->has('okta'));

        $registry = $this->app->make(TokenIssuerRegistryInterface::class);
        $this->assertSame('opaque', $this->app['config']->get('laranail.authkit.tokens.driver'));
        $this->assertNotNull($registry);
    }

    public function test_it_names_the_sign_in_extras(): void
    {
        $config = $this->app['config'];

        $this->assertSame(['email', 'sms'], AuthKit::passwordlessChannels());
        $this->assertTrue($config->get('laranail.authkit.passwordless.enabled'));
        $this->assertTrue($config->get('laranail.authkit.turnstile.enabled'));
        $this->assertSame('site', $config->get('laranail.authkit.turnstile.site_key'));
        $this->assertTrue($config->get('laranail.authkit.suspicious_login.enabled'));
        $this->assertSame(40, $config->get('laranail.authkit.suspicious_login.threshold'));
    }

    public function test_one_call_holds_a_guard_and_its_tables(): void
    {
        $builder = new AuthKitBuilder($this->app);
        $config = $this->app['config'];

        $builder->registersImplementation('staff', static fn (GuardSetup $staff) => $staff
            ->model(Staff::class)
            ->table(Table::Sessions, 'staff_and_all_sessions', 'testing'));

        $this->assertSame('staff_and_all_sessions', $config->get('laranail.authkit.sessions.table'));
        $this->assertSame('testing', $config->get('laranail.authkit.sessions.connection'));

        try {
            $builder->registersImplementation('partner', static fn (GuardSetup $partner) => $partner
                ->model(Partner::class)
                ->table(Table::Sessions, 'partner_sessions'));
            $this->fail('A second guard renamed an application-wide table.');
        } catch (InvalidArgumentException) {
            $this->assertNull($config->get('auth.guards.partner'));
        }
    }

    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), ConfiguresAuthKitProvider::class];
    }
}
