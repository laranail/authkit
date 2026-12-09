<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Enums;

/**
 * The one active factor an account carries, stored in `two_factor_method`.
 *
 * This is the allow-list: the column is a plain string, because an enum column cannot be widened on
 * every supported driver, and an architecture test requires every write to name a case here. A
 * stored value that is not a case reads as no factor at all, which fails closed.
 *
 * `TOTP` is derived from a shared secret and nothing is sent. `EMAIL` and `SMS` are delivered codes,
 * so they need a destination and a channel; what they have in common is that the proof arrives
 * rather than being computed, which is why `enabled()` treats them together.
 */
enum TwoFactorMethod: string
{
    case NONE = 'none';
    case TOTP = 'totp';
    case EMAIL = 'email';
    case SMS = 'sms';
}
