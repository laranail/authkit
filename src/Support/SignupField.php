<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

/** One extra question at sign-up. */
final readonly class SignupField
{
    /** @param array<int, mixed> $rules */
    public function __construct(
        public string $name,
        public array $rules,
        public string $label,
        public string $type,
        public bool $store,
    ) {}
}
