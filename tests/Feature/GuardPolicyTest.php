<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Feature;

use Closure;
use InvalidArgumentException;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\GuardSetup;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Models\SessionState;
use Simtabi\Laranail\AuthKit\Support\GuardPolicy;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Simtabi\Laranail\AuthKit\Support\AuthKitBuilder;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Partner;
use Simtabi\Laranail\AuthKit\Services\AccountLockout;

class GuardPolicyTest extends TestCase
{
    use RefreshDatabase;

    public function test_a_guard_requires_a_factor_the_application_does_not(): void
    {
        $this->guard(static fn (GuardSetup $partner) => $partner->requireTwoFactor());

        $this->assertTrue(AuthKit::twoFactorRequired('partner'));
        $this->assertFalse(AuthKit::twoFactorRequired('web'));
        $this->assertFalse(AuthKit::twoFactorRequired());
        $this->assertTrue(AuthKit::twoFactorRequiredAnywhere());
        $this->assertTrue(AuthKit::twoFactorEnabled());
        $this->assertContains('laranail-authkit-two-factor:required', AuthKit::accountMiddleware());
    }

    public function test_a_guard_may_be_excused_from_the_application_requirement(): void
    {
        config()->set('laranail.authkit.two_factor.required', true);
        $this->guard(static fn (GuardSetup $partner) => $partner->requireTwoFactor(false));

        $this->assertFalse(AuthKit::twoFactorRequired('partner'));
        $this->assertTrue(AuthKit::twoFactorRequired('web'));
    }

    public function test_a_guard_has_its_own_session_limits(): void
    {
        config()->set('laranail.authkit.sessions.idle_lock_minutes', 60);
        $this->guard(static fn (GuardSetup $partner) => $partner->sessionTimeouts(15, 480));
        $policy = $this->app->make(GuardPolicy::class);

        $this->assertSame(15, $policy->limit(PolicySetting::SessionsIdleLockMinutes, 'partner'));
        $this->assertSame(60, $policy->limit(PolicySetting::SessionsIdleLockMinutes, 'web'));
        $this->assertSame(480, $policy->limit(PolicySetting::SessionsAbsoluteLifetimeMinutes, 'partner'));
        $this->assertNull($policy->limit(PolicySetting::SessionsAbsoluteLifetimeMinutes, 'web'));
    }

    public function test_pruning_keeps_a_locked_row_while_any_guard_has_no_idle_lock(): void
    {
        $this->guard(static fn (GuardSetup $partner) => $partner->sessionTimeouts(15, 480));

        $sql = (new SessionState)->prunable()->toSql();

        // The application has no idle lock and no lifetime: locked rows stay, and age drops nothing.
        $this->assertStringContainsString('locked_at', $sql);
        $this->assertStringNotContainsString('started_at', $sql);
    }

    public function test_a_guard_has_its_own_lockout_and_session_cap(): void
    {
        $this->guard(static fn (GuardSetup $partner) => $partner->lockout(5, 30)->maxSessions(2));
        $policy = $this->app->make(GuardPolicy::class);

        $this->assertSame(5, $policy->limit(PolicySetting::LockoutMaxAttempts, 'partner'));
        $this->assertSame(100, $policy->limit(PolicySetting::LockoutMaxAttempts, 'web'));
        $this->assertSame(2, $policy->limit(PolicySetting::SessionsMaxPerAccount, 'partner'));

        $lockout = $this->app->make(AccountLockout::class);
        $user = (new Partner)->forceFill(['id' => 7, 'email' => 'partner@example.test']);

        foreach (range(1, 4) as $attempt) {
            $this->assertSame(0, $lockout->recordFailure($user, 'partner'));
        }

        $this->assertGreaterThan(0, $lockout->recordFailure($user, 'partner'));
    }

    public function test_it_refuses_a_lockout_past_the_ceiling(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->guard(static fn (GuardSetup $partner) => $partner->lockout(101));
    }

    public function test_a_guard_has_its_own_password_lengths(): void
    {
        $this->guard(static fn (GuardSetup $partner) => $partner->passwords(minLength: 20, maxLength: 128, checkBreached: false));

        $this->assertSame(20, AuthKit::passwordRequirements('partner')['min_length']);
        $this->assertSame(128, AuthKit::passwordRequirements('partner')['max_length']);
        $this->assertFalse(AuthKit::passwordRequirements('partner')['checks_breached']);
        $this->assertSame(15, AuthKit::passwordRequirements('web')['min_length']);
    }

    public function test_it_refuses_a_password_minimum_under_the_floor(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->guard(static fn (GuardSetup $partner) => $partner->passwords(minLength: 7));
    }

    public function test_it_refuses_a_timeout_under_a_minute(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->guard(static fn (GuardSetup $partner) => $partner->sessionTimeouts(0, null));
    }

    private function guard(Closure $setup): void
    {
        (new AuthKitBuilder($this->app))->registerGuard('partner', static fn (GuardSetup $partner) => $setup($partner->model(Partner::class)));
    }
}
