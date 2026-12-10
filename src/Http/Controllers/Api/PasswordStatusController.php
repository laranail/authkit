<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Carbon\CarbonImmutable;
use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordHistoryInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/**
 * What an account page shows about the password: whether its holder chose it, whether a change is
 * required, and, with `passwords.history` on, when it changed. Never a hash.
 */
final class PasswordStatusController
{
    use ResolvesAuthenticatedUser;

    public function show(
        Request $request,
        ChosenPasswordsInterface $chosenPasswords,
        PasswordChangeRequirementsInterface $passwordChanges,
        PasswordHistoryInterface $history,
    ): JsonResponse {
        $user = $this->authenticatedUser($request);
        $changes = $history->changedAt($user);

        return response()->json([
            'status' => 'success',
            'data'   => ['password' => [
                'chosen'          => $chosenPasswords->chosen($user),
                'change_required' => $passwordChanges->isRequired($user),
                'changes'         => $changes === null
                    ? null
                    : array_map(static fn (CarbonImmutable $time): string => $time->toIso8601String(), $changes),
            ]],
        ])->header('Cache-Control', 'no-store');
    }
}
