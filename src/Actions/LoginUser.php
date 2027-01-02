<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Contracts\Session\Session;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Events\SessionAuthenticated;
use Simtabi\Laranail\AuthKit\Contracts\LoginUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountStatusInterface;

class LoginUser implements LoginUserInterface
{
    public function __construct(
        private AuthFactory $auth,
        private Session $session,
        private Dispatcher $events,
        private AccountStatusInterface $accounts,
    ) {}

    /**
     * @throws AuthorizationException when the account may not sign in, before any session is started
     */
    public function execute(Authenticatable $user, string $guard, bool $remember = false): void
    {
        if (! $this->accounts->canSignIn($user)) {
            throw new AuthorizationException(__('laranail/authkit::messages.account_unavailable'));
        }

        $this->auth->guard($guard)->login($user, $remember);
        $this->session->regenerate();
        $this->events->dispatch(new SessionAuthenticated($user::class, (string) $user->getAuthIdentifier(), $guard, $remember));
    }
}
