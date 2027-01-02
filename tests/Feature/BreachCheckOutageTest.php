<?php

declare(strict_types=1);

use Psr\Log\LoggerInterface;
use Illuminate\Support\Facades\Event;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Simtabi\Laranail\AuthKit\Events\BreachCheckUnavailable;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

// The breach lookup fails open: an outage accepts a breached password. It still does, so an outage
// blocks no sign-up, but it is no longer silent.

function breachCheck(): bool
{
    return app(UncompromisedVerifier::class)->verify(['value' => TestCredentials::password(), 'threshold' => 0]);
}

beforeEach(function (): void {
    Event::fake([BreachCheckUnavailable::class]);
});

it('accepts the password, and logs and announces an unanswered lookup', function (): void {
    $this->pwnedRangeStatus = 503;
    $log = $this->spy(LoggerInterface::class);

    expect(breachCheck())->toBeTrue();

    Event::assertDispatched(BreachCheckUnavailable::class, fn (BreachCheckUnavailable $event): bool => $event->status === 503);
    $log->shouldHaveReceived('warning')->once();
});

it('says nothing when the lookup answers', function (): void {
    expect(breachCheck())->toBeTrue();

    Event::assertNotDispatched(BreachCheckUnavailable::class);
});

it('says nothing when reporting is switched off', function (): void {
    $this->pwnedRangeStatus = 503;
    config()->set('laranail.authkit.passwords.report_breach_outage', false);

    expect(breachCheck())->toBeTrue();

    Event::assertNotDispatched(BreachCheckUnavailable::class);
});
