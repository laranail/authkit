<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

/**
 * Masks a destination for a response that says where a code went.
 *
 * One implementation, so the hint on the challenge response, on a resend and on the management
 * endpoint cannot drift apart -- three places rendering "where did it go" separately is three
 * chances to return the whole address.
 *
 * It is a hint, not a redaction standard: it tells a user who owns the mailbox which of their
 * addresses was used, and tells someone who does not own it very little. An empty input stays empty,
 * so a caller with no destination cannot be handed a plausible-looking mask.
 */
final class DestinationMask
{
    public static function for(string $destination): string
    {
        $destination = trim($destination);

        if ($destination === '') {
            return '';
        }

        return str_contains($destination, '@')
            ? self::address($destination)
            : self::number($destination);
    }

    private static function address(string $address): string
    {
        [$local, $domain] = explode('@', $address, 2);

        // One leading character at most. mb_substr, not substr: splitting a multi-byte local part
        // mid-character produces invalid UTF-8, which a JSON response then cannot encode.
        $lead = mb_substr($local, 0, 1);

        return $lead . str_repeat('*', max(1, mb_strlen($local) - 1)) . '@' . $domain;
    }

    private static function number(string $number): string
    {
        $digits = preg_replace('/\D/', '', $number) ?? '';
        $tail = mb_substr($digits, -4);

        return $tail === '' ? '' : '*** *** ' . $tail;
    }
}
