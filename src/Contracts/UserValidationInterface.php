<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

/**
 * The seam in front of `Services\UserValidationService`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(UserValidationInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface UserValidationInterface
{
    /**
     * Validate input, throwing Illuminate\Validation\ValidationException on failure.
     *
     * @param array<string, mixed> $input
     * @param array<string, array<int, mixed>> $rules
     * @param array<string, string> $messages
     *
     * @return array<string, mixed> the validated subset
     */
    public function validate(array $input, array $rules, array $messages = [], ?string $errorBag = null): array;
}
