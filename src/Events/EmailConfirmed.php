<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Events;

/**
 * An account proved its email address.
 *
 * Dispatched from the framework's own `Illuminate\Auth\Events\Verified`, so a listener watches one
 * event whether the reader used Fortify's verification endpoint or a controller calling
 * `EmailVerificationRequest::fulfill()`. Writing the column is **not** one of those routes:
 * measured 2026-12-11, `Illuminate\Auth\MustVerifyEmail::markEmailAsVerified()` only saves, so an
 * application that proves an address that way dispatches `Verified` itself. Keying the relay to
 * the event rather than to a route is what makes that possible.
 *
 * Auth Kit keeps no second confirmation column to decide this: `MustVerifyEmail` is the authority,
 * as `Support\EmailVerification` explains.
 *
 * Carries no model instance and no address. The account is named the way every other event here
 * names it, by model class and identifier, and `confirmedAt` is the moment of the proof as an ISO
 * 8601 string, because a listener that queues cannot rely on "now" being the same when it runs.
 */
final readonly class EmailConfirmed
{
    public function __construct(
        public string $userType,
        public string $userId,
        public string $confirmedAt,
    ) {}
}
