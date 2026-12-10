<?php

declare(strict_types=1);

use Laravel\Fortify\FortifyServiceProvider;
use Laravel\Sanctum\SanctumServiceProvider;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\PasswordTools\Rules\StrongPassword;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\PasswordTools\Contracts\PasswordScorer;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Simtabi\Laranail\PasswordTools\Providers\PasswordToolsServiceProvider;

/**
 * `passwords.strength`: laranail/password-tools' zxcvbn score added to the password rules.
 */
trait PasswordStrengthEnvironment
{
    protected function getPackageProviders($app): array
    {
        return [
            FortifyServiceProvider::class,
            SanctumServiceProvider::class,
            AuthKitServiceProvider::class,
            PasswordToolsServiceProvider::class,
        ];
    }
}

uses(PasswordStrengthEnvironment::class);

/**
 * Sixteen characters walked along a keyboard: long enough for NIST, weak to zxcvbn. Only the two
 * ends of the row score 1; a window from the middle crosses rows and scores 3, which passes.
 */
function keyboardWalk(): string
{
    $rows = 'qwertyuiopasdfghjklzxcvbnm';

    return random_int(0, 1) === 0 ? substr($rows, 0, 16) : substr($rows, -16);
}

function strengthPasses(string $candidate): bool
{
    return validator(
        ['password' => $candidate, 'email' => 'ama@example.com', 'name' => 'Ama Mensah'],
        ['password' => AuthKit::passwordRules()],
    )->passes();
}

it('adds no score while switched off', function (): void {
    expect(collect(AuthKit::passwordRules())->contains(fn (mixed $rule): bool => $rule instanceof StrongPassword))->toBeFalse()
        ->and(AuthKit::passwordRequirements()['scores_strength'])->toBeFalse()
        ->and(strengthPasses(keyboardWalk()))->toBeTrue();
});

it('refuses a weak password once switched on, and says so in the requirements', function (): void {
    config(['laranail.authkit.passwords.strength' => true]);

    expect(strengthPasses(keyboardWalk()))->toBeFalse()
        ->and(strengthPasses(TestCredentials::password('strong')))->toBeTrue()
        ->and(AuthKit::passwordRequirements()['scores_strength'])->toBeTrue();
});

it('scores under the application policy too', function (): void {
    config(['laranail.authkit.passwords.policy' => 'application', 'laranail.authkit.passwords.strength' => true]);

    expect(collect(AuthKit::passwordRules())->contains(fn (mixed $rule): bool => $rule instanceof StrongPassword))->toBeTrue()
        ->and(AuthKit::passwordRequirements()['scores_strength'])->toBeTrue();
});

it('says so when strength is switched on without laranail/password-tools', function (): void {
    config(['laranail.authkit.passwords.strength' => true]);
    app()->offsetUnset(PasswordScorer::class);

    expect(fn () => AuthKit::passwordRules())->toThrow(RuntimeException::class, 'laranail/password-tools');
});
