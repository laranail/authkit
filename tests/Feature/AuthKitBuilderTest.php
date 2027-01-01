<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Feature;

use stdClass;
use LogicException;
use ReflectionClass;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Illuminate\Auth\GenericUser;
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\RateLimiting\Limit;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Events\ProfileUpdated;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\AuthKit\Support\AuthKitBuilder;
use Simtabi\Laranail\AuthKit\Contracts\TurnstileInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\ConfiguresAuthKitProvider;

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
                ->features('reset-passwords', 'registration')
                ->api(false)
                ->loginWith('email', 'username')
                ->requireTwoFactor()
                ->sessionTimeouts(idleMinutes: 15, absoluteMinutes: 600)
                ->set('redirects.after_logout', '/bye')
                ->redirectUsing(static fn (string $key): ?string => $key === 'after_login' ? '/home' : null)
                ->registrationAllowedWhen(static fn (RegistrationPath $path, ?string $email, bool $default): bool => $default && str_ends_with((string) $email, '@example.com'))
                ->accountActiveWhen(static fn (object $user, bool $default): bool => $default && ($user->suspended ?? false) === false)
                ->passwordRules(static fn (array $rules): array => [...$rules, 'ends_with:!'])
                ->limit('login', static fn (Request $request): Limit => Limit::perMinute(3)->by('custom'))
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
            static fn () => $builder->limit('no-such-endpoint', static fn () => Limit::none()),
        ] as $mistake) {
            try {
                $mistake();
                $this->fail('A mistake was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), ConfiguresAuthKitProvider::class];
    }
}
