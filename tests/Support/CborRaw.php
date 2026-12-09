<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Support;

/** @internal already-encoded CBOR, so the software authenticator can nest a map or a byte string. */
final readonly class CborRaw
{
    public function __construct(public string $bytes) {}
}
