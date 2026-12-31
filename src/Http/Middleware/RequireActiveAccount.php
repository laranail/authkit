<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Auth\AuthenticationException;
use Simtabi\Laranail\AuthKit\Support\SessionGuards;
use Simtabi\Laranail\AuthKit\Support\SessionRevocations;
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
    public function __construct(
        private AccountStatusInterface $accounts,
        private SessionGuards $guards,
        private SessionRevocations $revocations,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $this->endRevokedSessions($request);

        $user = $request->user();

        if ($user === null || $this->accounts->canSignIn($user)) {
            return $next($request);
        }

        return response()->json([
            'status' => 'failed',
            'data'   => ['reason' => 'account_unavailable', 'message' => __('laranail/authkit::messages.account_unavailable')],
        ], 403);
    }

    /**
     * For a browser session on an API route, which the `web` group's middleware never sees.
     */
    private function endRevokedSessions(Request $request): void
    {
        if (! $request->hasSession()) {
            return;
        }

        foreach ($this->guards->all() as $name => $guard) {
            $user = $guard->user();

            if ($user === null || ! $this->revocations->revoked($request->session(), $name, $user)) {
                continue;
            }

            $guard->logoutCurrentDevice();
            $request->session()->flush();

            throw new AuthenticationException('Unauthenticated.', [$name]);
        }
    }
}
