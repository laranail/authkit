<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Exceptions;

use Throwable;
use RuntimeException;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodeDeliveryFailure;

/**
 * A channel could not deliver a code.
 *
 * Thrown, never returned as false, and the reason is a closed enum rather than the provider's own
 * message: a transport error can carry the destination back in its text, and this reason reaches an
 * event an application may log.
 */
final class OneTimeCodeDeliveryException extends RuntimeException
{
    private function __construct(public readonly OneTimeCodeDeliveryFailure $failure, ?Throwable $previous)
    {
        parent::__construct($failure->message(), previous: $previous);
    }

    /**
     * The transport's own exception is kept as the previous one, for a log, and never read for the
     * reason: its message can quote the address or number it failed to reach.
     */
    public static function because(OneTimeCodeDeliveryFailure $failure, ?Throwable $previous = null): self
    {
        return new self($failure, $previous);
    }
}
