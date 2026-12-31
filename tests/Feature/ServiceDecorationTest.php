<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\AuthKit\Services;
use Simtabi\Laranail\AuthKit\Contracts;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/** Each seam and the class the provider binds it to. */
dataset('service seams', [
    'account lockout'       => [Contracts\AccountLockoutInterface::class, Services\AccountLockout::class],
    'browser sessions'      => [Contracts\BrowserSessionsInterface::class, Services\BrowserSessionService::class],
    'email change'          => [Contracts\EmailChangeInterface::class, Services\EmailChange::class],
    'login risk'            => [Contracts\LoginRiskAssessorInterface::class, Services\LoginRiskAssessor::class],
    'one-time-code limits'  => [Contracts\OneTimeCodeLimitsInterface::class, Services\OneTimeCodeLimits::class],
    'one-time codes'        => [Contracts\OneTimeCodesInterface::class, Services\OneTimeCodes::class],
    'security notices'      => [Contracts\SecurityNoticesInterface::class, Services\SecurityNotices::class],
    'turnstile'             => [Contracts\TurnstileInterface::class, Services\Turnstile::class],
    'two-factor'            => [Contracts\TwoFactorAuthenticationInterface::class, Services\TwoFactorAuthentication::class],
    'two-factor challenges' => [Contracts\TwoFactorChallengesInterface::class, Services\TwoFactorChallenges::class],
    'user validation'       => [Contracts\UserValidationInterface::class, Services\UserValidationService::class],
    'user presenter'        => [Contracts\UserPresenterInterface::class, Services\UserPresenter::class],
    'password confirmation' => [Contracts\PasswordConfirmationsInterface::class, Services\PasswordConfirmations::class],
    'passkey ceremonies'    => [Contracts\PasskeyCeremoniesInterface::class, Services\PasskeyCeremonies::class],
    'session states'        => [Contracts\SessionStatesInterface::class, Services\SessionStates::class],
    'token continuity'      => [Contracts\TokenContinuityInterface::class, Services\TokenContinuity::class],
    'policy settings'       => [Contracts\AuthKitSettingsInterface::class, Services\AuthKitSettings::class],
    'settings store'        => [Contracts\SettingsStoreInterface::class, Services\NullSettingsStore::class],
    'password normaliser'   => [Contracts\PasswordNormalizerInterface::class, Services\PasswordNormalizer::class],
    'password changes'      => [Contracts\PasswordChangeRequirementsInterface::class, Services\PasswordChangeRequirements::class],
]);

it('binds each seam to the shipped class', function (string $seam, string $class): void {
    expect(class_implements($class))->toHaveKey($seam)
        ->and(app($seam))->toBeInstanceOf($class);
})->with('service seams');

it('declares every public method of the shipped class on its seam', function (string $seam, string $class): void {
    // A method callers can reach on the class but not on the seam is one a decorator cannot forward.
    $methods = static fn (string $type): array => collect((new ReflectionClass($type))->getMethods(ReflectionMethod::IS_PUBLIC))
        ->reject(static fn (ReflectionMethod $method): bool => $method->isStatic() || $method->isConstructor())
        ->map(static fn (ReflectionMethod $method): string => $method->getName())
        ->sort()->values()->all();

    expect($methods($class))->not->toBeEmpty()->toBe($methods($seam));
})->with('service seams');

it('keeps each service at the lifetime its own binding gives it', function (): void {
    // Bound to the class name, so the seam resolves through the class's own binding.
    expect(app(Contracts\TwoFactorAuthenticationInterface::class))->toBe(app(Contracts\TwoFactorAuthenticationInterface::class))
        ->and(app(Contracts\TurnstileInterface::class))->toBe(app(Services\Turnstile::class));

    $risk = app(Contracts\LoginRiskAssessorInterface::class);
    expect(app(Contracts\LoginRiskAssessorInterface::class))->toBe($risk);

    app()->forgetScopedInstances();
    expect(app(Contracts\LoginRiskAssessorInterface::class))->not->toBe($risk);
});

it('routes the package\'s own calls through an application\'s decorator', function (): void {
    $calls = new ArrayObject;

    app()->extend(Contracts\AccountLockoutInterface::class, static fn (Contracts\AccountLockoutInterface $inner): Contracts\AccountLockoutInterface => new class($inner, $calls) implements Contracts\AccountLockoutInterface
    {
        public function __construct(private Contracts\AccountLockoutInterface $inner, private ArrayObject $calls) {}

        public function retryAfter(Authenticatable $user, string $guard): int
        {
            $this->calls[] = __FUNCTION__;

            return $this->inner->retryAfter($user, $guard);
        }

        public function assertUnlocked(Authenticatable $user, string $guard): void
        {
            $this->calls[] = __FUNCTION__;
            $this->inner->assertUnlocked($user, $guard);
        }

        public function lockedException(int $retryAfter): TooManyRequestsHttpException
        {
            return $this->inner->lockedException($retryAfter);
        }

        public function lockedMessage(int $retryAfter): string
        {
            return $this->inner->lockedMessage($retryAfter);
        }

        public function recordFailure(Authenticatable $user, string $guard): int
        {
            $this->calls[] = __FUNCTION__;

            return $this->inner->recordFailure($user, $guard);
        }

        public function retryAfterUnknownIdentifier(string $identifier, string $guard): int
        {
            $this->calls[] = __FUNCTION__;

            return $this->inner->retryAfterUnknownIdentifier($identifier, $guard);
        }

        public function recordUnknownIdentifierFailure(string $identifier, string $guard): int
        {
            $this->calls[] = __FUNCTION__;

            return $this->inner->recordUnknownIdentifierFailure($identifier, $guard);
        }

        public function recordSuccess(Authenticatable $user, string $guard): int
        {
            $this->calls[] = __FUNCTION__;

            return $this->inner->recordSuccess($user, $guard);
        }

        public function clear(Authenticatable $user, string $guard, string $reason = 'manual'): void
        {
            $this->inner->clear($user, $guard, $reason);
        }

        public function forget(Authenticatable $user, string $guard): void
        {
            $this->inner->forget($user, $guard);
        }

        public function keyFor(Authenticatable $user, string $guard): string
        {
            return $this->inner->keyFor($user, $guard);
        }
    });

    expect(TestCredentials::password('wrong'))->not->toBe(TestCredentials::password());
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);

    $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => TestCredentials::password('wrong')])
        ->assertStatus(422);

    expect($calls->getArrayCopy())->toContain('retryAfter')
        ->and(array_count_values($calls->getArrayCopy())['recordFailure'] ?? 0)->toBe(1);

    $calls->exchangeArray([]);

    $this->postJson('/api/auth/login', ['email' => 'unknown@example.test', 'password' => TestCredentials::password('wrong')])
        ->assertStatus(422);

    expect($calls->getArrayCopy())->toContain('retryAfterUnknownIdentifier')
        ->and(array_count_values($calls->getArrayCopy())['recordUnknownIdentifierFailure'] ?? 0)->toBe(1);
});
