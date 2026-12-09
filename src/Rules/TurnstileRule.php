<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use Simtabi\Laranail\AuthKit\Contracts\TurnstileInterface;

class TurnstileRule implements ValidationRule
{
    public function __construct(
        private TurnstileInterface $turnstile,
    ) {}

    /**
     * Run the validation rule.
     *
     * @param Closure(string, ?string=): PotentiallyTranslatedString $fail
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (empty($value) || ! $this->turnstile->validate(token: (string) $value)) {
            $fail(trans(key: 'The computer thinks you are a robot. Prove it wrong!'));
        }
    }
}
