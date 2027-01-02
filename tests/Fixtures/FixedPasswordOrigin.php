<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Fixtures;

use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;

/** Answers the same about every account: chosen, generated, or (null) not known. */
final readonly class FixedPasswordOrigin implements ChosenPasswordsInterface
{
    public function __construct(private ?bool $chosen) {}

    public function record(Authenticatable $user): void {}

    public function forget(Authenticatable $user): void {}

    public function chosen(Authenticatable $user): ?bool
    {
        return $this->chosen;
    }
}
