<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\AuthKit\Models\User;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

/** An application's own `App\Models\User`, which extends the base. */
final class SubclassedBaseUser extends User
{
    protected $table = 'users';
}

it('builds the subclass it is called on, through every chain method', function (): void {
    expect(SubclassedBaseUser::factory()->create())->toBeInstanceOf(SubclassedBaseUser::class)
        ->and(SubclassedBaseUser::factory()->unverified()->create())->toBeInstanceOf(SubclassedBaseUser::class)
        ->and(SubclassedBaseUser::factory()->count(2)->create())->each->toBeInstanceOf(SubclassedBaseUser::class)
        ->and(User::factory()->make())->not->toBeInstanceOf(SubclassedBaseUser::class);
});

it('creates a verified account, and an unverified one on request', function (): void {
    expect(User::factory()->create()->email_verified_at)->not->toBeNull()
        ->and(User::factory()->unverified()->create()->email_verified_at)->toBeNull();
});

it('gives no account a password that can be read off the skeleton', function (): void {
    $user = User::factory()->create();

    expect(Hash::check('password', $user->password))->toBeFalse();
});

it('gives an account the password a test asks for', function (): void {
    $plain = TestCredentials::password('base');
    $user = User::factory()->withPassword($plain)->create();

    expect(Hash::check($plain, $user->password))->toBeTrue();
});

it('keeps the two-factor secret and recovery codes out of an array and JSON', function (): void {
    $user = User::factory()->create();
    $user->forceFill(['two_factor_secret' => TestCredentials::secret(), 'two_factor_recovery_codes' => TestCredentials::secret('codes')]);

    expect($user->getHidden())->toContain('password', 'remember_token', 'two_factor_secret', 'two_factor_recovery_codes')
        ->and($user->toArray())->not->toHaveKeys(['password', 'two_factor_secret', 'two_factor_recovery_codes']);
});
