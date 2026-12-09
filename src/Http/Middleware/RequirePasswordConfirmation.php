<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Simtabi\Laranail\AuthKit\Contracts\PasswordConfirmationsInterface;

/**
 * Refuses a request whose credential has not confirmed its password recently.
 *
 * `423 Locked`, as Laravel's own `password.confirm` answers a JSON client, so a client that already
 * handles that status handles this one. The client sends `POST /user/confirm-password` and retries.
 */
final readonly class RequirePasswordConfirmation
{
    public function __construct(private PasswordConfirmationsInterface $confirmations) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $this->confirmations->isFresh($request)) {
            return response()->json([
                'status' => 'failed',
                'data'   => [
                    'reason'  => 'password_confirmation_required',
                    'message' => __('laranail/authkit::messages.password_confirmation_required'),
                ],
            ], 423);
        }

        return $next($request);
    }
}
