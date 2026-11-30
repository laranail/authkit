<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

/** The verdict on one successful sign-in. */
final readonly class LoginRiskAssessment
{
    /** @param list<string> $reasons */
    public function __construct(
        public int $score,
        public array $reasons,
        public bool $suspicious,
    ) {}
}
