<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * The steps a new account goes through. Whether one is done is asked of the application's own data,
 * so there is no progress table to keep in step with it.
 */
final class Onboarding
{
    /** @var array<string, OnboardingStep> */
    private array $steps = [];

    /** Declaring a name again returns the same step, to be changed. Steps run in the order declared. */
    public function step(string $name): OnboardingStep
    {
        return $this->steps[$name] ??= new OnboardingStep($name);
    }

    public function find(string $name): ?OnboardingStep
    {
        return $this->steps[$name] ?? null;
    }

    /** @return array<string, OnboardingStep> */
    public function steps(): array
    {
        return $this->steps;
    }

    /** The first required step this account has not finished. */
    public function pending(Authenticatable $user): ?OnboardingStep
    {
        foreach ($this->steps as $step) {
            if ($step->isRequired() && ! $step->isComplete($user)) {
                return $step;
            }
        }

        return null;
    }

    /** The first step, required or not, this account has not finished. */
    public function next(Authenticatable $user): ?OnboardingStep
    {
        foreach ($this->steps as $step) {
            if (! $step->isComplete($user)) {
                return $step;
            }
        }

        return null;
    }
}
