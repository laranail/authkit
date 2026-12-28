<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Contracts\Session\Session;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Contracts\LogoutUserInterface;

class LogoutUser implements LogoutUserInterface
{
    public function __construct(
        private AuthFactory $auth,
        private Session $session,
        private \Illuminate\Contracts\Events\Dispatcher $events,
    ) {}

    public function execute(string $guard): void
    {
        $guardInstance = $this->auth->guard($guard);
        $user = $guardInstance->user();

        if (method_exists($guardInstance, 'logout')) {
            $guardInstance->logout();
            $this->session->invalidate();
            $this->session->regenerateToken();
        } elseif (method_exists($guardInstance, 'forgetUser')) {
            $guardInstance->forgetUser();
        }

        $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\SessionLoggedOut($user === null ? null : $user::class, $user === null ? null : (string) $user->getAuthIdentifier(), $guard));
    }
}
