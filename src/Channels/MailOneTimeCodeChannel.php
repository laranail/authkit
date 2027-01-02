<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Channels;

use Throwable;
use SensitiveParameter;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Notifications\AnonymousNotifiable;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Notifications\OneTimeCode;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodeDeliveryFailure;
use Illuminate\Contracts\Notifications\Dispatcher as Notifications;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelInterface;
use Simtabi\Laranail\AuthKit\Exceptions\OneTimeCodeDeliveryException;

/**
 * The shipped channel: a code by mail, through Laravel's notification dispatcher.
 *
 * Routed with `AnonymousNotifiable`, copying `Services\EmailChange`, so the destination need not be
 * the user's own `email` column -- which matters for an address being verified, and for an account
 * whose contact address differs from its login identifier.
 */
final class MailOneTimeCodeChannel implements OneTimeCodeChannelInterface
{
    public function __construct(private Notifications $notifications) {}

    public function send(
        Authenticatable $user,
        string $destination,
        #[SensitiveParameter]
        string $code,
        int $expiresInMinutes,
        OneTimeCodePurpose $purpose,
    ): void {
        try {
            $this->notifications->send(
                (new AnonymousNotifiable)->route('mail', $destination),
                new OneTimeCode($code, $expiresInMinutes),
            );
        } catch (Throwable $exception) {
            // The transport's own message can quote the address it failed to reach, so it is kept
            // as the previous exception for a log and never promoted to the classified reason.
            throw OneTimeCodeDeliveryException::because(OneTimeCodeDeliveryFailure::TransportFailed, $exception);
        }
    }
}
