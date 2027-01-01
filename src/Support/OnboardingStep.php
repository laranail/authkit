<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use LogicException;
use Illuminate\Contracts\Auth\Authenticatable;

/** A step is either a page of the application's own (`url`) or a form (`field` and `save`). */
final class OnboardingStep
{
    private ?Closure $completedWhen = null;

    private ?Closure $save = null;

    private ?string $url = null;

    private ?string $title = null;

    private bool $required = true;

    /** @var array<string, SignupField> */
    private array $fields = [];

    public function __construct(public readonly string $name) {}

    public function title(string $title): self
    {
        $this->title = $title;

        return $this;
    }

    public function label(): string
    {
        return $this->title ?? ucfirst(str_replace(['-', '_'], ' ', $this->name));
    }

    /** @param Closure(Authenticatable): bool $check */
    public function completedWhen(Closure $check): self
    {
        $this->completedWhen = $check;

        return $this;
    }

    public function url(string $url): self
    {
        $this->url = $url;

        return $this;
    }

    public function pageUrl(): ?string
    {
        return $this->url;
    }

    /** @param array<int, mixed> $rules */
    public function field(string $name, array $rules, ?string $label = null, string $type = 'text'): self
    {
        $this->fields[$name] = new SignupField($name, $rules, $label ?? ucfirst(str_replace('_', ' ', $name)), $type, true);

        return $this;
    }

    /** @return array<string, SignupField> */
    public function fields(): array
    {
        return $this->fields;
    }

    /** @param Closure(Authenticatable, array<string, mixed>): void $save given the validated fields only */
    public function save(Closure $save): self
    {
        $this->save = $save;

        return $this;
    }

    public function optional(): self
    {
        $this->required = false;

        return $this;
    }

    public function isRequired(): bool
    {
        return $this->required;
    }

    public function isComplete(Authenticatable $user): bool
    {
        // Without a check nothing could ever complete it, and the account would be held there for good.
        if ($this->completedWhen === null) {
            throw new LogicException(sprintf('laranail/authkit: onboarding step [%s] has no completedWhen().', $this->name));
        }

        return ($this->completedWhen)($user) === true;
    }

    /** @param array<string, mixed> $data */
    public function store(Authenticatable $user, array $data): void
    {
        if ($this->save === null) {
            throw new LogicException(sprintf('laranail/authkit: onboarding step [%s] has fields but no save().', $this->name));
        }

        ($this->save)($user, $data);
    }
}
