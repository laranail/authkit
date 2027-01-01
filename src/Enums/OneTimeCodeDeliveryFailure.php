<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/**
 * Why a code was not delivered.
 *
 * A closed set of classified reasons, because this value travels on `OneTimeCodeDeliveryFailed`,
 * which an application may write to an audit log. A provider's own error text can quote the address
 * or the phone number it failed to reach, so it never becomes the reason.
 */
enum OneTimeCodeDeliveryFailure: string
{
    /** No channel is registered for the method, so nothing could have been sent. */
    case NoChannel = 'no_channel';

    /** The account has no destination for the method: the attribute is absent or empty. */
    case NoDestination = 'no_destination';

    /** A channel was registered and its transport refused the message. */
    case TransportFailed = 'transport_failed';

    /** The account may not use an emailed code for this step: it has a password of its own. */
    case NotAllowed = 'not_allowed';

    public function message(): string
    {
        return __('laranail/authkit::messages.one_time_code_' . $this->value);
    }
}
