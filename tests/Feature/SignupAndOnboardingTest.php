<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Simtabi\Laranail\AuthKit\Support\Signup;
use Illuminate\Validation\ValidationException;
use Laravel\Fortify\Contracts\CreatesNewUsers;
use Simtabi\Laranail\AuthKit\Support\Onboarding;
use Simtabi\Laranail\AuthKit\Support\AccountData;
use Simtabi\Laranail\AuthKit\Actions\CreateNewUser;
use Simtabi\Laranail\AuthKit\Support\AuthKitBuilder;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Actions\CompletePasswordlessLogin;
use Simtabi\Laranail\AuthKit\Http\Middleware\RequireOnboarding;
use Simtabi\Laranail\AuthKit\Contracts\VerifyPasswordlessCodeInterface;

/** @return array<string, string> */
function signupPayload(array $with = []): array
{
    $password = TestCredentials::password();

    return ['name' => 'Ada', 'email' => 'ada@example.com', 'password' => $password, 'password_confirmation' => $password, ...$with];
}

function signupAccount(): User
{
    return User::query()->create(['name' => 'Ada', 'email' => 'ada@example.com', 'password' => TestCredentials::password()]);
}

it('asks the extra questions, stores the declared ones and runs what follows', function (): void {
    $seen = null;
    Schema::table('users', fn (Blueprint $table) => $table->string('company')->nullable());
    (new AuthKitBuilder($this->app))->signup(function ($signup) use (&$seen): void {
        $signup->field('company', ['required', 'string'])
            ->field('terms', ['accepted'], store: false)
            ->after(function ($user, array $answers) use (&$seen): void {
                $seen = $answers;
            });
    });

    $user = app(CreateNewUser::class)->create(signupPayload(['company' => 'Analytical Engines', 'terms' => '1', 'email_verified_at' => '2026-01-01']));

    expect($user->fresh()->getAttribute('company'))->toBe('Analytical Engines')
        ->and($user->fresh()->getAttribute('email_verified_at'))->toBeNull()
        ->and($seen)->toBe(['company' => 'Analytical Engines', 'terms' => '1']);
});

it('refuses a sign-up that leaves a required question unanswered', function (): void {
    (new AuthKitBuilder($this->app))->signup(fn ($signup) => $signup->field('terms', ['accepted'], store: false));

    expect(fn () => app(CreatesNewUsers::class)->create(signupPayload()))->toThrow(ValidationException::class)
        ->and(User::query()->count())->toBe(0);
});

it('leaves no account behind when a sign-up hook fails', function (): void {
    (new AuthKitBuilder($this->app))->signup(fn ($signup) => $signup->after(fn () => throw new RuntimeException('no workspace')));

    expect(fn () => app(CreateNewUser::class)->create(signupPayload()))->toThrow(RuntimeException::class)
        ->and(User::query()->count())->toBe(0);
});

it('holds an account at its first required step until the step is done', function (): void {
    (new AuthKitBuilder($this->app))->onboarding(function (Onboarding $onboarding): void {
        $onboarding->step('tour')->completedWhen(fn () => false)->optional();
        $onboarding->step('profile')->completedWhen(fn (User $user) => $user->name === 'Done');
    });
    Route::middleware(['web', 'auth', RequireOnboarding::ALIAS])->get('/inside', fn () => 'inside');
    Route::middleware(['web', 'auth', RequireOnboarding::ALIAS])->get('/auth/onboarding/profile', fn () => 'the step');
    $user = signupAccount();

    $this->actingAs($user)->get('/inside')->assertRedirect('/auth/onboarding/profile');
    $this->actingAs($user)->getJson('/inside')->assertForbidden()->assertJsonPath('step', 'profile');
    $this->actingAs($user)->get('/auth/onboarding/profile')->assertOk();

    $user->forceFill(['name' => 'Done'])->save();

    $this->actingAs($user)->get('/inside')->assertOk();
    expect(app(Onboarding::class)->next($user)?->name)->toBe('tour');
});

it('refuses a step that could never be completed', function (): void {
    (new AuthKitBuilder($this->app))->onboarding(fn (Onboarding $onboarding) => $onboarding->step('profile'));

    expect(fn () => app(Onboarding::class)->pending(signupAccount()))->toThrow(LogicException::class);
});

it('exports the account without its credentials, with the application\'s sections', function (): void {
    $user = signupAccount();
    $user->forceFill(['remember_token' => TestCredentials::secret('remember')])->save();
    (new AuthKitBuilder($this->app))->exportData('orders', fn (User $owner) => [['owner' => $owner->getKey()]]);

    $data = app(AccountData::class)->for($user->fresh());

    expect($data['account'])->toHaveKey('email')->not->toHaveKeys(['password', 'remember_token'])
        ->and($data['orders'])->toBe([['owner' => $user->getKey()]]);
});

it('refuses an extra question that would write over the address or the password', function (string $name): void {
    expect(fn () => app(Signup::class)->field($name, ['required']))->toThrow(InvalidArgumentException::class);
})->with(['name', 'email', 'Password', 'password_confirmation']);

it('binds the code check a browser sign-in uses', function (): void {
    expect(app(VerifyPasswordlessCodeInterface::class))->toBeInstanceOf(CompletePasswordlessLogin::class);
});
