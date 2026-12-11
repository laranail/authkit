<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Rules;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\ValidationRule;
use Simtabi\Laranail\AuthKit\Contracts\UsernameHistoryInterface;

/**
 * Refuse a username another account released inside the reserve window.
 *
 * Uniqueness against the live column is the database's job, and `Rule::unique` already asks it. This
 * is the other half: a handle somebody gave up last week still points at them in other people's
 * links, screenshots and memories, so handing it to a stranger immediately is an impersonation
 * surface the uniqueness constraint cannot see.
 *
 * The account's own earlier handles are not refused -- taking your old name back is not
 * impersonation -- and with `usernames.history` off the rule is never built at all.
 */
final readonly class UsernameNotRecentlyHeld implements ValidationRule
{
    public function __construct(
        private Authenticatable $user,
        private UsernameHistoryInterface $history,
    ) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value) || trim($value) === '') {
            return;
        }

        if ($this->history->heldByAnother($value, $this->user)) {
            $fail('laranail/authkit::messages.username_recently_held')->translate();
        }
    }
}
