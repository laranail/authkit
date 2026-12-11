<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Database\Factories;

use Illuminate\Support\Str;
use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\AuthKit\Models\User;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<User>
 */
class UserFactory extends Factory
{
    /**
     * The hash every account gets unless a test asks for a known password.
     *
     * Generated when first needed, never written down: a literal here is read by secret scanners as a
     * real credential, and the skeleton's `'password'` would let a seeded account be signed into by
     * anyone who has read the skeleton. Hashing is slow, so it is done once per process.
     */
    protected static ?string $hash = null;

    protected $model = User::class;

    /**
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'name'              => fake()->name(),
            'email'             => fake()->unique()->safeEmail(),
            'email_verified_at' => now(),
            'password'          => static::$hash ??= Hash::make(bin2hex(random_bytes(16))),
            'remember_token'    => Str::random(10),
        ];
    }

    public function unverified(): static
    {
        return $this->state(fn (): array => ['email_verified_at' => null]);
    }

    /** Give the account a password the test knows, which it must supply. */
    public function withPassword(string $plain): static
    {
        return $this->state(fn (): array => ['password' => Hash::make($plain)]);
    }

    /**
     * Build another model class that extends the base user, such as the application's own `User`.
     *
     * The base model's `newFactory()` calls this, so `App\Models\User::factory()->create()` returns an
     * `App\Models\User` and not the class the factory was written for.
     *
     * @param class-string<User> $model
     */
    public function forModel(string $model): static
    {
        $clone = clone $this;
        $clone->model = $model;

        return $clone;
    }

    /**
     * Keep the model across `state()`, `count()` and the other chain methods, which each build a new
     * factory from a fixed list of properties that does not include it.
     *
     * @param array<string, mixed> $arguments
     */
    protected function newInstance(array $arguments = [])
    {
        $next = parent::newInstance($arguments);
        $next->model = $this->model;

        return $next;
    }
}
