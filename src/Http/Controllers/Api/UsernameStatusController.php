<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Carbon\CarbonImmutable;
use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Contracts\UsernameHistoryInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/**
 * What an account page shows about the username: the handle, when it may next change, and, with
 * `usernames.history` on, when it changed before.
 *
 * Never the earlier handles themselves. The account's own history is readable by the account, but
 * returning the values here would put them in every client's cache and log for a page that only
 * needs to say "you changed this twice" -- and the reserve window, which is what the values are
 * kept for, is enforced on the way in, not displayed on the way out.
 */
final class UsernameStatusController
{
    use ResolvesAuthenticatedUser;

    public function show(Request $request, UsernameHistoryInterface $history): JsonResponse
    {
        $user = $this->authenticatedUser($request);
        $changes = $history->changedAt($user);
        $allowedAt = $history->changeAllowedAt($user);

        return response()->json([
            'status' => 'success',
            'data'   => ['username' => [
                'current'           => $user->getAttribute('username'),
                'change_allowed_at' => $allowedAt?->toIso8601String(),
                'changes'           => $changes === null
                    ? null
                    : array_map(static fn (CarbonImmutable $time): string => $time->toIso8601String(), $changes),
            ]],
        ])->header('Cache-Control', 'no-store');
    }
}
