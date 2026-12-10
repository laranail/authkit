<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Validation\Rules\Password;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

// A form shows what the password must be, read from the policy it is validated against. And an
// application may ask for less at sign-up: no name, or the password once.

trait RegistrationFormEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('laranail.authkit.passwords.check_breached', false);
    }
}

uses(RegistrationFormEnvironment::class);

// Password::defaults() is process-wide; another test must not inherit this file's default.
afterEach(function (): void {
    Password::$defaultCallback = null;
});

it('describes the NIST policy it validates against, and follows its settings', function (): void {
    expect(AuthKit::passwordRequirements())->toBe([
        'policy'          => 'nist', 'min_length' => 15, 'max_length' => 64, 'checks_breached' => false,
        'mixed_case'      => false, 'letters' => false, 'numbers' => false, 'symbols' => false,
        'scores_strength' => false,
    ]);

    config(['laranail.authkit.passwords.min_length' => 20]);

    expect(AuthKit::passwordRequirements()['min_length'])->toBe(20);

    // The description and the validation agree: one character short fails, the minimum passes.
    $short = substr(TestCredentials::password('long') . TestCredentials::password('longer'), 0, 19);
    expect(validator(['password' => $short], ['password' => AuthKit::passwordRules()])->fails())->toBeTrue()
        ->and(validator(['password' => $short . 'q'], ['password' => AuthKit::passwordRules()])->passes())->toBeTrue();
});

it('describes the application\'s own default when that is the policy', function (): void {
    config(['laranail.authkit.passwords.policy' => 'application']);
    Password::defaults(fn () => Password::min(10)->mixedCase()->numbers());

    expect(AuthKit::passwordRequirements())->toMatchArray([
        'policy' => 'application', 'min_length' => 10, 'mixed_case' => true, 'numbers' => true, 'symbols' => false,
    ]);
});

it('refuses to describe a policy it does not know', function (): void {
    config(['laranail.authkit.passwords.policy' => 'lenient']);

    expect(fn () => AuthKit::passwordRequirements())->toThrow(InvalidArgumentException::class, "must be 'nist' or 'application'");
});

it('asks for a name and the password twice, as before', function (): void {
    $password = TestCredentials::password();

    $this->postJson('api/auth/register', ['email' => 'yaw@example.com', 'password' => $password])
        ->assertUnprocessable()->assertJsonValidationErrors(['name', 'password']);
});

it('registers without a name or a confirmation once the application asks for neither', function (): void {
    config(['laranail.authkit.registration.require_name' => false, 'laranail.authkit.registration.confirm_password' => false]);

    $this->postJson('api/auth/register', ['email' => 'yaw@example.com', 'password' => TestCredentials::password()])
        ->assertCreated();

    expect(User::query()->where('email', 'yaw@example.com')->value('name'))->toBe('');
});
