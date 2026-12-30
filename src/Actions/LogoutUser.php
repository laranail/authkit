<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Http\Request;
use Illuminate\Contracts\Session\Session;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Support\SessionGuards;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Contracts\LogoutUserInterface;

class LogoutUser implements LogoutUserInterface
{
    public function __construct(
        private AuthFactory $auth,
        private Session $session,
        private \Illuminate\Contracts\Events\Dispatcher $events,
        private Request $request,
        private SessionGuards $sessionGuards,
        private AccountKey $accounts,
    ) {}

    public function execute(string $guard): void
    {
        $guardInstance = $this->auth->guard($guard);
        $user = $guardInstance->user();

        if (method_exists($guardInstance, 'logout')) {
            $guardInstance->logout();
            $this->session->invalidate();
            $this->session->regenerateToken();
        } else {
            if ($user !== null) {
                $this->endBrowserSignIn($user, $guard);
            }

            if (method_exists($guardInstance, 'forgetUser')) {
                $guardInstance->forgetUser();
            }
        }

        $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\SessionLoggedOut($user === null ? null : $user::class, $user === null ? null : (string) $user->getAuthIdentifier(), $guard));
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

        $ended = false;

        foreach ($this->sessionGuards->all() as $name => $sessionGuard) {
            $signedIn = $sessionGuard->user();

            if ($signedIn !== null && $this->accounts->for($signedIn, $name) === $this->accounts->for($user, $name)) {
                $sessionGuard->logout();
                $ended = true;
            }
        }

        if ($ended) {
            $this->request->session()->invalidate();
            $this->request->session()->regenerateToken();
        }
    }
}
