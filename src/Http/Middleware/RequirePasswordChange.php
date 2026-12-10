<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Symfony\Component\HttpFoundation\Response;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

/**
 * Holds an account flagged for a password change to the routes that change it.
 *
 * A flagged account reaches only the password-update, reset, confirmation and logout routes, by
 * name, under any prefix: Fortify's, the preset's and this package's API name them the same way.
 * Anything else answers a JSON client with `403` and the reason `password_change_required`, and
 * redirects a browser to the password-update screen when the application has one
 * (`user-password.edit`, under the current route's own name prefix first), or answers `403`.
 * Put it after authentication; a guest passes through.
 */
final readonly class RequirePasswordChange
{
    /** Route-name patterns a flagged account may still reach, as `Request::routeIs()` reads them. */
    private const array ALLOWED_ROUTES = [
        'logout', '*.logout',
        'password.*', '*.password.*',
        'user-password.*', '*.user-password.*',
        'user-confirm-password.*', '*.user-confirm-password.*',
    ];

    public function __construct(
        private PasswordChangeRequirementsInterface $requirements,
        private Router $router,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if ($user === null || ! $this->requirements->isRequired($user) || $request->routeIs(...self::ALLOWED_ROUTES)) {
            return $next($request);
        }

        $message = __('laranail/authkit::messages.password_change_required');

        if ($request->expectsJson()) {
            return response()->json([
                'status' => 'failed',
                'data'   => ['reason' => 'password_change_required', 'message' => $message],
            ], 403);
        }

        $screen = $this->passwordScreen($request);

        if ($screen === null) {
            abort(403, $message);
        }

        return redirect()->route($screen);
    }

    /**
     * The password-update screen nearest the current route: `user-password.edit` under the current
     * route's own name prefix, then under each shorter prefix, then bare. A multi-guard preset names
     * one per mount, and this picks the one the request is already in.
     */
    private function passwordScreen(Request $request): ?string
    {
        $segments = explode('.', (string) $request->route()?->getName());
        array_pop($segments);

        while (true) {
            $name = implode('.', [...$segments, 'user-password', 'edit']);

            if ($this->router->has($name)) {
                return $name;
            }

            if ($segments === []) {
                return null;
            }

            array_pop($segments);
        }
    }
}
