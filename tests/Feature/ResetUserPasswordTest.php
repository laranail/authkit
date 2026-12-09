<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

it('hashes and persists the new password', function (): void {
    expect(TestCredentials::password('new'))->not->toBe(TestCredentials::password('old'));

    $user = User::factory()->create([
        'password'       => Hash::make(TestCredentials::password('old')),
        'remember_token' => TestCredentials::secret('remember'),
    ]);
    $user->createToken('stolen-token');

    app(ResetUserPassword::class)->reset($user, [
        'password'              => TestCredentials::password('new'),
        'password_confirmation' => TestCredentials::password('new'),
    ]);

    expect(Hash::check(TestCredentials::password('new'), $user->fresh()->password))->toBeTrue()
        ->and(Hash::check(TestCredentials::password('old'), $user->password))->toBeFalse()
        ->and($user->fresh()->remember_token)->toBeNull()
        ->and($user->fresh()->tokens()->count())->toBe(0);
});

// These two passed whatever the action did: a reset that never threw skipped the catch, and no
// assertion ran at all. Each now fails unless validation is refused on the password.
it('fails validation when password confirmation does not match', function (): void {
    expect(TestCredentials::password('different'))->not->toBe(TestCredentials::password('new'));

    $user = User::factory()->create();

    expect(fn () => app(ResetUserPassword::class)->reset($user, [
        'password'              => TestCredentials::password('new'),
        'password_confirmation' => TestCredentials::password('different'),
    ]))->toThrow(fn (ValidationException $e) => expect($e->errors())->toHaveKey('password'));
});

it('fails validation when password is missing', function (): void {
    $user = User::factory()->create();

    expect(fn () => app(ResetUserPassword::class)->reset($user, []))
        ->toThrow(fn (ValidationException $e) => expect($e->errors())->toHaveKey('password'));
});

function seedResetSession(string $id, ?int $userId): void
{
    DB::table('sessions')->insert([
        'id'            => $id,
        'user_id'       => $userId,
        'ip_address'    => '10.0.0.1',
        'user_agent'    => 'Other/1.0',
        'payload'       => '',
        'last_activity' => time(),
    ]);
}

it('signs every other browser out when a password is reset', function (): void {
    config()->set('session.driver', 'database');
    $user = User::factory()->create();
    $bystander = User::factory()->create();
    seedResetSession('intruder-laptop', $user->getKey());
    seedResetSession('intruder-phone', $user->getKey());
    seedResetSession('someone-else', $bystander->getKey());

    app(ResetUserPassword::class)->reset($user, [
        'password'              => TestCredentials::password('new'),
        'password_confirmation' => TestCredentials::password('new'),
    ]);

    expect(DB::table('sessions')->where('user_id', $user->getKey())->count())->toBe(0)
        ->and(DB::table('sessions')->where('id', 'someone-else')->count())->toBe(1);
});

it('keeps the other browsers when ending sessions on reset is switched off', function (): void {
    config()->set('session.driver', 'database');
    config()->set('laranail.authkit.passwords.end_sessions_on_reset', false);
    $user = User::factory()->create();
    seedResetSession('kept-laptop', $user->getKey());

    app(ResetUserPassword::class)->reset($user, [
        'password'              => TestCredentials::password('new'),
        'password_confirmation' => TestCredentials::password('new'),
    ]);

    expect(DB::table('sessions')->where('id', 'kept-laptop')->count())->toBe(1);
});

it('integrates with laravel password broker for a full reset flow', function (): void {
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password('old'))]);

    $token = Password::broker()->createToken($user);

    $status = Password::broker()->reset(
        [
            'email'                 => $user->email,
            'password'              => TestCredentials::password('broker'),
            'password_confirmation' => TestCredentials::password('broker'),
            'token'                 => $token,
        ],
        function ($user, $password) {
            app(ResetUserPassword::class)->reset($user, [
                'password'              => $password,
                'password_confirmation' => $password,
            ]);
        },
    );

    expect($status)->toBe(Password::PASSWORD_RESET)
        ->and(Hash::check(TestCredentials::password('broker'), $user->fresh()->password))->toBeTrue();
});
