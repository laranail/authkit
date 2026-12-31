<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\CurrentGuard;
use Symfony\Component\HttpFoundation\Response;

final class RequireTwoFactorAuthentication
{
    public function __construct(
        private TwoFactorAuthenticationInterface $twoFactor,
        private CurrentGuard $currentGuard,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if ($user === null) {
            abort(401);
        }

        if (! $this->twoFactor->enabled($user)) {
            return $this->refuse($request, 'two_factor_enrolment_required', __('laranail/authkit::messages.two_factor_required'));
        }

        $token = method_exists($user, 'currentAccessToken') ? $user->currentAccessToken() : null;

        if ($token !== null) {
            $abilities = $token->abilities ?? $token->oauth_scopes ?? $token->scopes ?? [];
            $verified = is_array($abilities) && in_array('two-factor:verified', $abilities, true);
        } else {
            $verified = $request->hasSession()
                && AuthKit::twoFactorVerified($request->session(), $this->currentGuard->sessionGuardFor($user) ?? $this->currentGuard->name(), $user);
        }

        if (! $verified) {
            return $this->refuse($request, 'mfa_required', __('laranail/authkit::messages.mfa_required'));
        }

        return $next($request);
    }

    /**
     * 403 either way. A JSON client also gets a `status` it can branch on -- enrol, or answer the
     * challenge -- because a translated message is not something a client should parse. A browser
     * gets the framework's own 403 page, as before.
     */
    private function refuse(Request $request, string $status, string $message): Response
    {
        if ($request->expectsJson()) {
            return new JsonResponse(['status' => $status, 'message' => $message], 403);
        }

        abort(403, $message);
    }
}
