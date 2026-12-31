<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Support;

use SensitiveParameter;
use Illuminate\Contracts\Hashing\Hasher;

/** Counts the expensive hash operations, which are what a response time shows. */
final class CountingHasher implements Hasher
{
    public int $operations = 0;

    public function __construct(private readonly Hasher $inner) {}

    public function info($hashedValue)
    {
        return $this->inner->info($hashedValue);
    }

    public function make(#[SensitiveParameter] $value, array $options = [])
    {
        $this->operations++;

        return $this->inner->make($value, $options);
    }

    public function check(#[SensitiveParameter] $value, $hashedValue, array $options = [])
    {
        if ((string) $hashedValue !== '') {
            $this->operations++;
        }

        return $this->inner->check($value, $hashedValue, $options);
    }

    public function needsRehash($hashedValue, array $options = [])
    {
        return $this->inner->needsRehash($hashedValue, $options);
    }

    public function verifyConfiguration($value): bool
    {
        return true;
    }
}
