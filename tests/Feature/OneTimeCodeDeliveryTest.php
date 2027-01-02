<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Simtabi\Laranail\AuthKit\Events;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodes;
use Simtabi\Laranail\AuthKit\Support\DestinationMask;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Actions\SendTwoFactorCode;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodeDeliveryFailure;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelInterface;
use Simtabi\Laranail\AuthKit\Exceptions\OneTimeCodeDeliveryException;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelRegistryInterface;

it('sends a code through the registered mail channel and returns a masked hint', function (): void {
    Notification::fake();
    Event::fake([Events\OneTimeCodeSent::class]);

    $user = User::factory()->create(['email' => 'ama@example.com']);

    $hint = app(SendTwoFactorCode::class)->execute($user, TwoFactorMethod::EMAIL, OneTimeCodePurpose::TwoFactorChallenge);

    expect($hint)->toBe('a**@example.com');

    Notification::assertSentOnDemand(OneTimeCode::class);
    Event::assertDispatched(
        Events\OneTimeCodeSent::class,
        fn (Events\OneTimeCodeSent $event): bool => $event->channel === 'mail'
            && $event->method === 'email'
            && $event->purpose === '2fa-challenge'
            && $event->destinationHint === 'a**@example.com',
    );

    // The code is live for the identifier that binds account, purpose and method -- and nowhere
    // else, which is what every caller then validates against.
    $identity = app(OneTimeCodeIdentity::class)->for($user, OneTimeCodePurpose::TwoFactorChallenge, TwoFactorMethod::EMAIL);
    expect(Simtabi\Laranail\AuthKit\Models\OneTimeCode::query()->where('identifier', $identity)->count())->toBe(1);
});

/** G2, at the action: an unregistered channel must refuse rather than report a code sent. */
it('refuses when no channel is registered for the method', function (): void {
    Notification::fake();
    Event::fake([Events\OneTimeCodeDeliveryFailed::class, Events\OneTimeCodeSent::class]);

    // A destination is needed to reach the channel check at all: the action refuses a missing
    // destination first, which is why this points SMS at a column the workbench has.
    config(['laranail.authkit.two_factor.destinations.sms' => 'username']);
    $user = User::factory()->create(['username' => '+254712345678']);

    // SMS has no shipped channel: the package registers mail only, deliberately.
    expect(app(OneTimeCodeChannelRegistryInterface::class)->has('sms'))->toBeFalse()
        ->and(fn () => app(SendTwoFactorCode::class)->execute($user, TwoFactorMethod::SMS, OneTimeCodePurpose::TwoFactorChallenge))
        ->toThrow(OneTimeCodeDeliveryException::class);

    Notification::assertNothingSent();
    Event::assertNotDispatched(Events\OneTimeCodeSent::class);
    Event::assertDispatched(
        Events\OneTimeCodeDeliveryFailed::class,
        fn (Events\OneTimeCodeDeliveryFailed $event): bool => $event->reason === 'no_channel',
    );
});

it('refuses when the account has no destination for the method', function (): void {
    Notification::fake();
    Event::fake([Events\OneTimeCodeDeliveryFailed::class]);

    config(['laranail.authkit.two_factor.destinations.email' => 'username']);
    $user = User::factory()->create(['username' => null]);

    expect(fn () => app(SendTwoFactorCode::class)->execute($user, TwoFactorMethod::EMAIL, OneTimeCodePurpose::TwoFactorChallenge))
        ->toThrow(OneTimeCodeDeliveryException::class);

    Notification::assertNothingSent();
    Event::assertDispatched(
        Events\OneTimeCodeDeliveryFailed::class,
        fn (Events\OneTimeCodeDeliveryFailed $event): bool => $event->reason === 'no_destination',
    );
});

it('leaves no live code behind when the transport refuses', function (): void {
    Event::fake([Events\OneTimeCodeDeliveryFailed::class]);

    $user = User::factory()->create(['email' => 'ama@example.com']);

    app(OneTimeCodeChannelRegistryInterface::class)->register('mail', new class implements OneTimeCodeChannelInterface
    {
        public function send(
            Authenticatable $user,
            string $destination,
            string $code,
            int $expiresInMinutes,
            OneTimeCodePurpose $purpose,
        ): void {
            throw OneTimeCodeDeliveryException::because(OneTimeCodeDeliveryFailure::TransportFailed);
        }
    });

    expect(fn () => app(SendTwoFactorCode::class)->execute($user, TwoFactorMethod::EMAIL, OneTimeCodePurpose::TwoFactorChallenge))
        ->toThrow(OneTimeCodeDeliveryException::class);

    // A code the user never received must not sit there occupying the identifier: the next attempt
    // replaces it anyway, but until then a failed send would have looked like a live code.
    $identity = app(OneTimeCodeIdentity::class)->for($user, OneTimeCodePurpose::TwoFactorChallenge, TwoFactorMethod::EMAIL);
    expect(Simtabi\Laranail\AuthKit\Models\OneTimeCode::query()->where('identifier', $identity)->count())->toBe(0);

    Event::assertDispatched(
        Events\OneTimeCodeDeliveryFailed::class,
        fn (Events\OneTimeCodeDeliveryFailed $event): bool => $event->reason === 'transport_failed',
    );
});

it('forgets a code without consuming one, and tolerates a missing table', function (): void {
    $user = User::factory()->create();
    $identity = app(OneTimeCodeIdentity::class)->for($user, OneTimeCodePurpose::TwoFactorStepUp, TwoFactorMethod::EMAIL);
    $codes = app(OneTimeCodes::class);

    $code = $codes->generate($identity);
    $codes->forget($identity);

    expect($codes->validate($identity, $code->token))->toBeFalse();

    // An application that set run_migrations false and never published this migration has no table.
    // DeleteUser calls this inside a transaction, where a failed statement aborts the whole
    // transaction on PostgreSQL -- so the table is checked, not the failure caught.
    config(['laranail.authkit.one_time_codes.table' => 'authkit_codes_that_do_not_exist']);

    $codes->forget($identity);

    expect(true)->toBeTrue();
});

/** G9. One implementation, so the hint cannot drift across the responses that render it. */
it('never returns a non-empty destination unchanged', function (): void {
    $destinations = [
        'ama@example.com'     => 'a**@example.com',
        'a@example.com'       => 'a*@example.com',
        'kofi.mensah@mail.co' => 'k**********@mail.co',
        '+254712345678'       => '*** *** 5678',
        '0712345678'          => '*** *** 5678',
        'ÄÖÜtest@example.com' => 'Ä******@example.com',
    ];

    foreach ($destinations as $destination => $expected) {
        $masked = DestinationMask::for((string) $destination);

        expect($masked)->toBe($expected)
            ->and($masked)->not->toBe((string) $destination)
            ->and(mb_check_encoding($masked, 'UTF-8'))->toBeTrue();
    }

    // An empty input stays empty: a caller with no destination must not be handed a mask that
    // looks like one.
    expect(DestinationMask::for(''))->toBe('')
        ->and(DestinationMask::for('   '))->toBe('')
        ->and(DestinationMask::for('not-a-number'))->toBe('');
});
