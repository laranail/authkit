<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

/**
 * A bound on the shape, as at the two-factor challenge edge and for the same reason: this edge
 * cannot know the configured code length without first reading the challenge from the cache, and a
 * length filter is not what bounds guessing. The store's attempt budget, the per-account budget and
 * the route limiter are.
 */
final class CompletePasswordlessLoginRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /** @return array<string, array<int, string>> */
    public function rules(): array
    {
        return [
            'challenge_token' => ['required', 'string', 'size:64'],
            'code'            => ['required', 'string', 'min:1', 'max:64', 'regex:/^[\x21-\x7e]+$/'],
        ];
    }
}
