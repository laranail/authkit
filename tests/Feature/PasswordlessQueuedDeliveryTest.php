<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Testing\TestResponse;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Support\Facades\Notification;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Simtabi\Laranail\AuthKit\Events\OneTimeCodeSent;
use Simtabi\Laranail\AuthKit\Jobs\DeliverOneTimeCode;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;

// Only a registered address is sent anything, so a send made inside the request makes it answer
// later than an unregistered one. The delivery is queued, and encrypted: the job carries the code.

trait QueuedDeliveryEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.passwordless.enabled', true);
    }
}

uses(QueuedDeliveryEnvironment::class);

beforeEach(function (): void {
    Notification::fake();
    cache()->flush();

    $this->user = User::factory()->create(['email' => 'ama@example.com']);
});

function startPasswordless(string $email): TestResponse
{
    return test()->postJson('api/auth/passwordless/start', ['email' => $email, 'channel' => 'email']);
}

it('queues the delivery, encrypted, and sends nothing inside the request', function (): void {
    Queue::fake();

    startPasswordless('ama@example.com')->assertStatus(202);

    Notification::assertNothingSent();
    Queue::assertPushed(
        DeliverOneTimeCode::class,
        fn (DeliverOneTimeCode $job): bool => $job instanceof ShouldQueue && $job instanceof ShouldBeEncrypted,
    );
});

it('queues nothing for an unregistered address', function (): void {
    Queue::fake();

    startPasswordless('nobody@example.com')->assertStatus(202);

    Queue::assertNothingPushed();
});

it('delivers a code that signs in when the job runs', function (): void {
    Queue::fake();
    Event::fake([OneTimeCodeSent::class]);

    $token = startPasswordless('ama@example.com')->json('data.challenge_token');

    app()->call([Queue::pushed(DeliverOneTimeCode::class)->first(), 'handle']);

    $code = '';
    Notification::assertSentOnDemand(OneTimeCode::class, function (OneTimeCode $notification) use (&$code): bool {
        $code = $notification->code;

        return true;
    });
    Event::assertDispatched(OneTimeCodeSent::class);

    test()->postJson('api/auth/passwordless/verify', ['challenge_token' => $token, 'code' => $code])->assertOk();
});

it('sends inside the request when queueing is switched off', function (): void {
    Queue::fake();
    config()->set('laranail.authkit.passwordless.queue_delivery', false);

    startPasswordless('ama@example.com')->assertStatus(202);

    Queue::assertNothingPushed();
    Notification::assertSentOnDemand(OneTimeCode::class);
});
