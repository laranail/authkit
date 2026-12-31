<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Notification;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;

trait PasswordlessEnumerationEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.passwordless.enabled', true);
        $app['config']->set('laranail.authkit.passwordless.attempts_per_minute', 100);
        $app['config']->set('laranail.authkit.one_time_code.verify_max_attempts', 3);
        $app['config']->set('laranail.authkit.lockout.max_attempts', 2);
    }
}

uses(PasswordlessEnumerationEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();

    $this->user = User::factory()->create(['email' => 'ama@example.com']);
});

/** @return list<array{int, mixed}> what a caller sees for each wrong code */
function wrongCodes(string $email, int $times): array
{
    $start = test()->postJson('api/auth/passwordless/start', ['email' => $email, 'channel' => 'email']);

    $seen = [];

    foreach (range(1, $times) as $attempt) {
        $response = test()->postJson('api/auth/passwordless/verify', [
            'challenge_token' => $start->json('data.challenge_token'),
            'code'            => 'wrong-code',
        ]);
        $seen[] = [$response->getStatusCode(), $response->json('message')];
    }

    return $seen;
}

it('bounds wrong codes the same for a registered and an unregistered address', function (): void {
    // Retry-after counts down by the second, so both sides must share one instant.
    $this->freezeTime();

    $known = wrongCodes('ama@example.com', 5);
    $unknown = wrongCodes('nobody@example.com', 5);

    expect(array_column($known, 0))->toBe([422, 422, 422, 429, 429])
        ->and($unknown)->toEqual($known);
});

it('does not tell a locked account from an unregistered address without a right code', function (): void {
    $lockout = app(AccountLockoutInterface::class);
    $lockout->recordFailure($this->user, 'web');
    $lockout->recordFailure($this->user, 'web');

    expect($lockout->retryAfter($this->user, 'web'))->toBeGreaterThan(0)
        ->and(wrongCodes('ama@example.com', 2))->toEqual(wrongCodes('nobody@example.com', 2));
});
