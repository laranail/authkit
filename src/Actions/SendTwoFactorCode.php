<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Events\OneTimeCodeSent;
use Simtabi\Laranail\AuthKit\Support\DestinationMask;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodeDeliveryFailure;
use Simtabi\Laranail\AuthKit\Events\OneTimeCodeDeliveryFailed;
use Simtabi\Laranail\AuthKit\Exceptions\OneTimeCodeDeliveryException;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelRegistryInterface;

/**
 * Mints a code for one account, step and method, and sends it.
 *
 * Extracted rather than left in `TwoFactorAuthentication` for all three of the stated reasons: it
 * is a distinct operation with its own failure mode (delivery), its collaborators have to be
 * injected for it to be testable at all, and it has three callers -- enrolment, the login challenge
 * and a step-up.
 *
 * It returns the masked destination so a caller can say where the code went without resolving the
 * destination a second time, and throws `OneTimeCodeDeliveryException` on every failure, so no
 * caller can proceed believing a code was delivered.
 */
final class SendTwoFactorCode
{
    public function __construct(
        private Repository $config,
        private Dispatcher $events,
        private OneTimeCodesInterface $codes,
        private OneTimeCodeIdentity $identity,
        private OneTimeCodeChannelRegistryInterface $channels,
    ) {}

    public function execute(
        Authenticatable $user,
        TwoFactorMethod $method,
        OneTimeCodePurpose $purpose,
        ?string $destination = null,
    ): string {
        // A caller names the destination when the step is about one address in particular: an
        // email verification code must reach the address being verified, whatever attribute the
        // two-factor method is configured to read.
        if ($destination === null) {
            $this->assertDeliverable($user, $method, $purpose);
            $destination = $this->destinationFor($user, $method);
        } elseif (trim($destination) === '') {
            $this->fail($user, $purpose, $method, OneTimeCodeDeliveryFailure::NoDestination);
        } elseif ($this->channels->get($this->channelFor($method)) === null) {
            $this->fail($user, $purpose, $method, OneTimeCodeDeliveryFailure::NoChannel);
        }
        $channelName = $this->channelFor($method);
        $channel = $this->channels->get($channelName);

        if ($channel === null) {
            // Unreachable: assertDeliverable() above refuses an unregistered channel through
            // fail(), which is `: never`. Stated because the check and this resolution are two
            // separate registry reads, so nothing else ties them together -- and because calling
            // send() on null would be a fatal where the design requires a classified refusal.
            throw OneTimeCodeDeliveryException::because(OneTimeCodeDeliveryFailure::NoChannel);
        }

        $code = $this->codes->generate($this->identity->for($user, $purpose, $method));
        $hint = DestinationMask::for($destination);

        try {
            $channel->send(
                $user,
                $destination,
                $code->token,
                (int) $this->config->get('laranail.authkit.one_time_codes.validity_minutes', 10),
                $purpose,
            );
        } catch (OneTimeCodeDeliveryException $exception) {
            // The code is dropped: leaving it live would let a second attempt that does deliver
            // land inside the first one's window with a different code already issued.
            $this->codes->forget($this->identity->for($user, $purpose, $method));
            $this->dispatchFailure($user, $purpose, $method, $exception->failure->value);

            throw $exception;
        }

        $this->events->dispatch(new OneTimeCodeSent(
            $user::class,
            (string) $user->getAuthIdentifier(),
            $purpose->value,
            $method->value,
            $channelName,
            $hint,
        ));

        return $hint;
    }

    /**
     * The two preconditions that do not depend on anything being written yet.
     *
     * Public and called twice -- here, and by `TwoFactorAuthentication::beginChannel()` before it
     * writes the method -- because a refused precondition must leave no trace. Without that call,
     * an SMS enrolment on an application with no phone column wrote `two_factor_method = 'sms'`
     * and then refused: inert, since `enabled()` needs a confirmation, but `show` reported a method
     * the account does not have, after a request that failed. A *transport* failure is different
     * and still leaves the method written -- the send was genuinely attempted, and the enrolment is
     * retryable.
     *
     * Two config reads and one attribute read, so checking twice is cheaper than a second
     * implementation that could disagree with this one.
     */
    public function assertDeliverable(
        Authenticatable $user,
        TwoFactorMethod $method,
        OneTimeCodePurpose $purpose,
    ): void {
        if ($this->destinationFor($user, $method) === '') {
            $this->fail($user, $purpose, $method, OneTimeCodeDeliveryFailure::NoDestination);
        }

        if ($this->channels->get($this->channelFor($method)) === null) {
            $this->fail($user, $purpose, $method, OneTimeCodeDeliveryFailure::NoChannel);
        }
    }

    /**
     * The attribute holding the destination is the application's to name, and the application owns
     * the column: this package does not own the users table, so it ships no migration for either.
     * That is the same reasoning `login.identifiers` already states for its own columns.
     */
    private function destinationFor(Authenticatable $user, TwoFactorMethod $method): string
    {
        $attribute = (string) $this->config->get(
            'laranail.authkit.two_factor.destinations.' . $method->value,
            $method === TwoFactorMethod::SMS ? 'phone' : 'email',
        );

        $value = method_exists($user, 'getAttribute') ? $user->getAttribute($attribute) : null;

        return is_scalar($value) ? trim((string) $value) : '';
    }

    private function channelFor(TwoFactorMethod $method): string
    {
        return (string) $this->config->get(
            'laranail.authkit.two_factor.channels.' . $method->value,
            $method === TwoFactorMethod::SMS ? 'sms' : 'mail',
        );
    }

    private function fail(
        Authenticatable $user,
        OneTimeCodePurpose $purpose,
        TwoFactorMethod $method,
        OneTimeCodeDeliveryFailure $failure,
    ): never {
        $this->dispatchFailure($user, $purpose, $method, $failure->value);

        throw OneTimeCodeDeliveryException::because($failure);
    }

    private function dispatchFailure(
        Authenticatable $user,
        OneTimeCodePurpose $purpose,
        TwoFactorMethod $method,
        string $reason,
    ): void {
        $this->events->dispatch(new OneTimeCodeDeliveryFailed(
            $user::class,
            (string) $user->getAuthIdentifier(),
            $purpose->value,
            $method->value,
            $reason,
        ));
    }
}
