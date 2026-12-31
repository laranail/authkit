<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Requests;

use Laravel\Fortify\Http\Requests\VerifyEmailRequest;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;

/**
 * Fortify's signed-link check, reading the address through whichever class of the account has
 * `MustVerifyEmail`: the signed-in one may not ({@see EmailVerification::subject()}).
 */
final class SharedAccountVerifyEmailRequest extends VerifyEmailRequest
{
    public function authorize(): bool
    {
        $user = $this->user();

        if ($user === null) {
            return false;
        }

        // A model with the methods but not the contract verified by link before, and still does.
        $subject = EmailVerification::subject($user) ?? $user;

        return hash_equals((string) $user->getAuthIdentifier(), (string) $this->route('id'))
            && hash_equals(sha1($subject->getEmailForVerification()), (string) $this->route('hash'));
    }
}
