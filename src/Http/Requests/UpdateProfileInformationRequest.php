<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Requests;

use Illuminate\Validation\Rule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Contracts\Validation\ValidationRule;

class UpdateProfileInformationRequest extends FormRequest
{
    /**
     * @param ValidationRule|null $usernameHistory the reserve-window rule, which needs the account
     *                                             and so can only be supplied by the action; HTTP
     *                                             validation checks shape and uniqueness, and the
     *                                             action is the authority on the rest
     *
     * @return array<string, array<int, mixed>>
     */
    public static function rulesFor(string $table, mixed $ignoreId = null, ?ValidationRule $usernameHistory = null): array
    {
        return [
            'name'  => ['required', 'string', 'max:255'],
            'email' => [
                'required',
                'string',
                'email',
                'max:255',
                Rule::unique(table: $table)->ignore(id: $ignoreId),
            ],
            // `sometimes`, so a form that does not collect a username is unaffected and an account
            // that has none keeps none. Nullable, because giving a handle up is a thing to allow.
            'username' => array_values(array_filter([
                'sometimes',
                'nullable',
                'string',
                'max:255',
                Rule::unique(table: $table)->ignore(id: $ignoreId),
                $usernameHistory,
            ])),
        ];
    }

    /** @return array<string, array<int, mixed>> */
    public function rules(): array
    {
        return self::rulesFor(table: $this->user()?->getTable() ?? 'users', ignoreId: $this->user()?->getKey());
    }
}
