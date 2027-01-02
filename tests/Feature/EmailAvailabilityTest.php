<?php

declare(strict_types=1);

use Simtabi\Laranail\AuthKit\Models\User;
use Illuminate\Support\Facades\Notification;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Contracts\EmailAvailabilityInterface;

function emailAvailabilityUser(string $email): User
{
    return User::query()->forceCreate(['name' => 'Ada', 'email' => $email, 'password' => bcrypt(TestCredentials::password())]);
}

it('refuses an address another account holds', function (): void {
    Notification::fake();
    emailAvailabilityUser('held@example.com');

    app(EmailChangeInterface::class)->request(emailAvailabilityUser('ada@example.com'), 'HELD@example.com');
})->throws(ValidationException::class);

it('asks the bound answer which addresses are taken', function (): void {
    Notification::fake();
    emailAvailabilityUser('held@example.com');
    $user = emailAvailabilityUser('ada@example.com');
    app()->instance(EmailAvailabilityInterface::class, new class implements EmailAvailabilityInterface
    {
        public function taken(Illuminate\Database\Eloquent\Model $user, string $email): bool
        {
            return false;
        }
    });

    app(EmailChangeInterface::class)->request($user, 'held@example.com');

    expect(app(EmailChangeInterface::class)->pending($user)['email'])->toBe('held@example.com');
});
