<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Simtabi\Laranail\AuthKit\Contracts\LogoutUserInterface;
use Simtabi\Laranail\AuthKit\Events\SessionLoggedOut;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Support\GuardSignOut;
use Simtabi\Laranail\AuthKit\Support\SessionGuards;

class LogoutUser implements LogoutUserInterface
{
    public function __construct(
        private AuthFactory $auth,
        private Session $session,
        private Dispatcher $events,
        private Request $request,
        private SessionGuards $sessionGuards,
        private AccountKey $accounts,
        private GuardSignOut $signOut,
    ) {}

    public function execute(string $guard): void
    {
        $guardInstance = $this->auth->guard($guard);
        $user = $guardInstance->user();

        if (method_exists($guardInstance, 'logout')) {
            $guardInstance->logout();
            $this->signOut->forget($this->session, $guard);
        } else {
            if ($user !== null) {
                $this->endBrowserSignIn($user, $guard);
            }

            if (method_exists($guardInstance, 'forgetUser')) {
                $guardInstance->forgetUser();
            }
        }

        $this->events->dispatch(new SessionLoggedOut($user === null ? null : $user::class, $user === null ? null : (string) $user->getAuthIdentifier(), $guard));
    }

    /**
     * A first-party SPA authenticates through `sanctum` with a session cookie, and `sanctum` has no
     * logout of its own: end the session guard holding the same account.
     */
    private function endBrowserSignIn(Authenticatable $user, string $guard): void
    {
        if (! $this->request->hasSession()) {
            return;
        }

        $ended = [];

        foreach ($this->sessionGuards->all() as $name => $sessionGuard) {
            $signedIn = $sessionGuard->user();

            if ($signedIn !== null && $this->accounts->for($signedIn, $name) === $this->accounts->for($user, $name)) {
                $sessionGuard->logout();
                $ended[] = $name;
            }
        }

        foreach ($ended as $name) {
            $this->signOut->forget($this->request->session(), $name);
        }
    }
}
