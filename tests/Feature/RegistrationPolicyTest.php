<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;

// One answer for every path that creates an account, so switching registration off cannot leave a
// second way in open. The provider path is exercised end to end in authkit-social-login.

trait RegistrationPolicyEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
    }
}

uses(RegistrationPolicyEnvironment::class);

function registrationPayload(): array
{
    $password = TestCredentials::password();

    return [
        'name'                  => 'Ama Mensah',
        'email'                 => 'ama.mensah@example.com',
        'password'              => $password,
        'password_confirmation' => $password,
    ];
}

it('registers over the API while registration is open, as before', function (): void {
    $this->postJson('api/auth/register', registrationPayload())->assertCreated();

    expect(User::query()->where('email', 'ama.mensah@example.com')->exists())->toBeTrue();
});

it('refuses to create an account once registration is closed', function (): void {
    config(['laranail.authkit.registration.enabled' => false]);

    $this->postJson('api/auth/register', registrationPayload())
        ->assertForbidden()
        ->assertJsonPath('message', __('laranail/authkit::messages.registration_closed'));

    expect(User::query()->where('email', 'ama.mensah@example.com')->exists())->toBeFalse();
});

it('lets the provider path follow the main switch until it is set on its own', function (): void {
    $policy = app(RegistrationPolicyInterface::class);

    expect($policy->allows(RegistrationPath::Provider))->toBeTrue();

    config(['laranail.authkit.registration.enabled' => false]);
    expect($policy->allows(RegistrationPath::Provider))->toBeFalse()
        ->and($policy->allows(RegistrationPath::Password))->toBeFalse();

    // Sign up with a provider only: the form is closed and a provider still creates accounts.
    config(['laranail.authkit.registration.providers' => true]);
    expect($policy->allows(RegistrationPath::Provider))->toBeTrue()
        ->and($policy->allows(RegistrationPath::Password))->toBeFalse();

    // Existing accounts only: a provider signs people in and creates no one.
    config(['laranail.authkit.registration.enabled' => true, 'laranail.authkit.registration.providers' => false]);
    expect($policy->allows(RegistrationPath::Provider))->toBeFalse()
        ->and($policy->allows(RegistrationPath::Password))->toBeTrue();
});

it('asks a bound policy with the address being registered', function (): void {
    $asked = [];
    app()->instance(RegistrationPolicyInterface::class, new class($asked) implements RegistrationPolicyInterface
    {
        public function __construct(private array &$asked) {}

        public function allows(RegistrationPath $path, ?string $email = null): bool
        {
            $this->asked[] = [$path, $email];

            return str_ends_with((string) $email, '@invited.example');
        }
    });

    $this->postJson('api/auth/register', registrationPayload())->assertForbidden();
    $this->postJson('api/auth/register', ['email' => 'kofi@invited.example'] + registrationPayload())->assertCreated();

    expect($asked)->toBe([
        [RegistrationPath::Password, 'ama.mensah@example.com'],
        [RegistrationPath::Password, 'kofi@invited.example'],
    ]);
});
