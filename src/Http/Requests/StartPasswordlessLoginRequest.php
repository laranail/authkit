<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Requests;

use Illuminate\Validation\Rule;
use Illuminate\Foundation\Http\FormRequest;
use Simtabi\Laranail\AuthKit\Support\AuthKit;

/**
 * The identifier is validated for shape only -- never for existence.
 *
 * An `exists` rule here would answer the enumeration question in the validation errors, which is
 * the one thing this flow is built not to do. The channel list comes from configuration, so a
 * channel the application has switched off is refused before anything is sent.
 */
final class StartPasswordlessLoginRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /** @return array<string, array<int, mixed>> */
    public function rules(): array
    {
        $field = AuthKit::loginField();

        return [
            $field => array_values(array_filter([
                'required',
                'string',
                'max:255',
                AuthKit::loginIsEmailOnly() ? 'email' : null,
            ])),
            'channel' => ['sometimes', 'string', Rule::in(AuthKit::passwordlessChannels())],
        ];
    }

    public function identifier(): string
    {
        return (string) $this->validated(AuthKit::loginField());
    }

    public function channel(): string
    {
        $channels = AuthKit::passwordlessChannels();

        return (string) ($this->validated()['channel'] ?? ($channels[0] ?? 'email'));
    }
}
