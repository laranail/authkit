<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use SensitiveParameter;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;

/**
 * Delivers a one-time code to one destination.
 *
 * **`void`, and it throws on failure.** Not a boolean, and this is deliberate against the house
 * precedent: `laranail/notifications`' own `NotificationChannelInterface` mandates the opposite --
 * implementations MUST fail soft and report a transport error through a boolean -- and its
 * `SmsChannel::send()` returns false on missing configuration and swallows every `Throwable`. A
 * boolean here would leave authkit holding a code that was never sent and a caller that cannot tell,
 * so an adapter over such a channel is the thing that converts that false into
 * `Exceptions\OneTimeCodeDeliveryException`.
 *
 * The destination is passed in rather than read from the user, so a channel works for an address
 * the account does not own -- a new address being verified, for instance.
 */
interface OneTimeCodeChannelInterface
{
    public function send(
        Authenticatable $user,
        string $destination,
        #[SensitiveParameter]
        string $code,
        int $expiresInMinutes,
        OneTimeCodePurpose $purpose,
    ): void;
}
