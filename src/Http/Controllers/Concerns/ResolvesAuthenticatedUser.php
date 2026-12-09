<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Concerns;

use LogicException;
use Illuminate\Http\Request;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Resolves the authenticated user once, and says out loud that it cannot be null.
 *
 * Every route that reaches these controllers sits behind authentication middleware, so
 * `$request->user()` cannot return null there -- but it is typed `?Authenticatable`, and nothing in
 * the code said the routes guarantee otherwise. The result was 31 static-analysis findings reading
 * "Authenticatable|null given", each one a place where a misrouted controller would have become a
 * TypeError inside a service rather than a diagnosable failure at the edge.
 *
 * Resolving here states the invariant in one place and fails with a message naming the route, which
 * is the only way the null can actually arise: a route registered without the middleware. That is a
 * misconfiguration rather than an unauthenticated request, so it is a 500 and not a 401 -- answering
 * 401 would present a packaging bug as a credentials problem and hide it.
 *
 * It also collapses repeated resolution. `TwoFactorManagementController::show()` called
 * `$request->user()` five times for one response, each going back through the guard.
 */
trait ResolvesAuthenticatedUser
{
    protected function authenticatedUser(Request $request): Authenticatable
    {
        $user = $request->user();

        if ($user === null) {
            throw new LogicException(sprintf(
                'laranail/authkit expected an authenticated user on [%s]. The route must be '
                . 'registered behind authentication middleware; see docs/api-routes.md.',
                $request->route()?->getName() ?? $request->path(),
            ));
        }

        return $user;
    }

    /**
     * The same user, where the collaborator being called persists it.
     *
     * `EmailChange` is typed against `Model` because it writes and saves; this package does not own
     * the users table but it does require the user to be an Eloquent model, which `DeleteUser`
     * already asserts of the configured provider model. Checking it here means a non-Eloquent user
     * fails with a message naming the requirement rather than at the first `save()`.
     */
    protected function authenticatedUserModel(Request $request): Authenticatable&Model
    {
        $user = $this->authenticatedUser($request);

        if (! $user instanceof Model) {
            throw new LogicException(sprintf(
                'laranail/authkit needs the authenticated user to be an Eloquent model to change '
                . 'its email; [%s] is not one.',
                $user::class,
            ));
        }

        return $user;
    }
}
