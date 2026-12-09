<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;
use Simtabi\Laranail\AuthKit\Support\AuthKit;

class ResetPasswordRequest extends FormRequest
{
    /** @return array<string, array<int, mixed>> */
    public static function rulesFor(): array
    {
        return [
            'password' => ['required', 'string', ...AuthKit::passwordRules(), 'confirmed'],
        ];
    }

    /** @return array<string, array<int, mixed>> */
    public function rules(): array
    {
        return self::rulesFor();
    }
}
