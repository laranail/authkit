<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Database\Factories;

use Illuminate\Support\Str;
use Simtabi\Laranail\AuthKit\Models\OneTimeCode;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<OneTimeCode>
 */
class OneTimeCodeFactory extends Factory
{
    protected $model = OneTimeCode::class;

    public function definition(): array
    {
        return [
            'identifier' => fake()->unique()->safeEmail(),
            // A stand-in for the keyed hash OneTimeCodes stores; use OneTimeCodes::generate()
            // when a test needs the plain code.
            'token'      => hash(algo: 'sha256', data: Str::random(length: 6)),
            'expires_at' => now()->addMinutes(value: 10),
        ];
    }

    public function expired(): static
    {
        return $this->state(fn (): array => [
            'expires_at' => now()->subMinute(),
        ]);
    }
}
