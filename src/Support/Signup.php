<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;

/** What sign-up asks beyond the address and password, and what happens to the answers. */
final class Signup
{
    /** @var array<string, SignupField> */
    private array $fields = [];

    /** @var list<Closure(Authenticatable, array<string, mixed>): void> */
    private array $after = [];

    /**
     * @param array<int, mixed> $rules Validation rules for the answer.
     * @param bool $store Written to the account's column of the same name. False for a consent box and the like.
     */
    public function field(string $name, array $rules, ?string $label = null, string $type = 'text', bool $store = true): self
    {
        $this->fields[$name] = new SignupField($name, $rules, $label ?? ucfirst(str_replace('_', ' ', $name)), $type, $store);

        return $this;
    }

    /**
     * Run in the transaction that creates the account, so a failure leaves no account behind.
     *
     * @param Closure(Authenticatable, array<string, mixed>): void $hook
     */
    public function after(Closure $hook): self
    {
        $this->after[] = $hook;

        return $this;
    }

    /** @return array<string, SignupField> */
    public function fields(): array
    {
        return $this->fields;
    }

    /** @return array<string, array<int, mixed>> */
    public function rules(): array
    {
        return array_map(static fn (SignupField $field): array => $field->rules, $this->fields);
    }

    /**
     * The answers that go on the account: declared, stored fields only, never whatever else was posted.
     *
     * @param array<string, mixed> $input
     *
     * @return array<string, mixed>
     */
    public function stored(array $input): array
    {
        $names = array_keys(array_filter($this->fields, static fn (SignupField $field): bool => $field->store));

        return array_intersect_key($input, array_flip($names));
    }

    /** @param array<string, mixed> $input */
    public function runAfter(Authenticatable $user, array $input): void
    {
        $answers = array_intersect_key($input, $this->fields);

        foreach ($this->after as $hook) {
            $hook($user, $answers);
        }
    }
}
