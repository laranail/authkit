<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;

/**
 * Refuses a token or session whose account may no longer sign in.
 *
 * `403` with `account_unavailable`. Nothing is revoked or signed out, so enabling the account
 * again restores every credential it had; a client that must lose them for good is revoked by
 * the application. Put it after authentication. A request with no user passes through.
 */
final readonly class RequireActiveAccount
{
    public function __construct(private AccountStatusInterface $accounts) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if ($user === null || $this->accounts->canSignIn($user)) {
            return $next($request);
        }

        return response()->json([
            'status' => 'failed',
            'data'   => ['reason' => 'account_unavailable', 'message' => __('laranail/authkit::messages.account_unavailable')],
        ], 403);
    }
}
