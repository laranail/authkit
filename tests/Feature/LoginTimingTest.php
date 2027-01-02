<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Simtabi\Laranail\AuthKit\Tests\Support\CountingHasher;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

beforeEach(function (): void {
    $this->user = User::factory()->create(['email' => 'ama@example.com']);
    $this->hasher = new CountingHasher(app('hash')->driver());
    $hasher = $this->hasher;
    app('hash')->extend('counting', static fn (): CountingHasher => $hasher);
    config()->set('hashing.driver', 'counting');
    app()->forgetInstance('hash.driver');
    app('auth')->forgetGuards();
});

function hashOperations(string $email): int
{
    test()->hasher->operations = 0;
    test()->postJson('api/auth/login', ['email' => $email, 'password' => TestCredentials::password('wrong')])->assertStatus(422);

    return test()->hasher->operations;
}

it('spends a password hash on an address that has no account, as on one that has', function (): void {
    expect(hashOperations('ama@example.com'))->toBe(1)
        ->and(hashOperations('nobody@example.com'))->toBe(1);
});

it('spends a password hash on an account that has no password', function (): void {
    // Past the model's `hashed` cast, which would hash an empty string.
    DB::table('users')->where('id', $this->user->id)->update(['password' => '']);

    expect(hashOperations('ama@example.com'))->toBe(1);
});
