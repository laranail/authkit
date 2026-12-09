<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Simtabi\Laranail\AuthKit\Enums\SessionVerdict;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;

/**
 * Refuses a locked or expired token or browser session, and counts the request as activity.
 *
 * `423` with `session_locked` while locked: the client asks for the password and sends it to
 * `POST /user/unlock`. `401` with `session_expired` once the absolute lifetime has passed: the
 * credential is already gone and the client signs in again. Put it after authentication.
 */
final readonly class RequireUnlockedSession
{
    public function __construct(private SessionStatesInterface $sessions) {}

    public function handle(Request $request, Closure $next): Response
    {
        return match ($this->sessions->inspect($request)) {
            SessionVerdict::Active  => $next($request),
            SessionVerdict::Locked  => $this->refuse('session_locked', 423),
            SessionVerdict::Expired => $this->refuse('session_expired', 401),
        };
    }

    private function refuse(string $reason, int $status): Response
    {
        return response()->json([
            'status' => 'failed',
            'data'   => ['reason' => $reason, 'message' => __("laranail/authkit::messages.{$reason}")],
        ], $status);
    }
}
