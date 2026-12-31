<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

it('answers a bad reset token the same whether or not the address is registered', function (): void {
    User::factory()->create(['email' => 'known@example.com']);
    $password = TestCredentials::password();

    $attempt = fn (string $email) => $this->postJson('api/auth/reset-password', [
        'token'                 => TestCredentials::secret('reset'),
        'email'                 => $email,
        'password'              => $password,
        'password_confirmation' => $password,
    ]);

    $known = $attempt('known@example.com');
    $unknown = $attempt('unknown@example.com');

    expect($known->getStatusCode())->toBe(422)
        ->and($unknown->getStatusCode())->toBe(422)
        ->and($unknown->json())->toBe($known->json());
});
