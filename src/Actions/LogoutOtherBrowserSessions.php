<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Http\Request;
use Illuminate\Contracts\Auth\Factory;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Support\ActiveGuard;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\AuthKit\Contracts\LogoutOtherBrowserSessionsInterface;

class LogoutOtherBrowserSessions implements LogoutOtherBrowserSessionsInterface
{
    public function __construct(
        private readonly BrowserSessionsInterface $sessions,
        private Factory $auth,
        private Request $request,
        private PasswordNormalizerInterface $passwords,
        private ActiveGuard $activeGuard,
        private AccountKey $accounts,
    ) {}

    public function execute(Authenticatable $user, ?string $currentSessionId = null, ?string $guard = null): int
    {
        // Both halves are needed and neither is sufficient. Rotating the remembered password hash
        // is what actually stops the other browsers on their next request; deleting the rows is
        // what stops them still being listed as active devices afterwards.
        $guard ??= $this->activeGuard->resolve($this->request);
        $guardInstance = $this->auth->guard($guard);
        $guardUser = $guardInstance->user();

        if (
            method_exists($guardInstance, 'logoutOtherDevices')
            && $this->request->hasSession()
            && $guardUser !== null
            && $this->accounts->for($guardUser, $guard) === $this->accounts->for($user, $guard)
        ) {
            $password = $this->request->input('password');

            if (is_string($password) && $password !== '') {
                // The guard re-checks the password against the stored hash before rotating it, so
                // with Unicode normalisation on it is handed the form that hash was made from.
                if ($this->passwords->enabled()) {
                    $password = $this->passwords->matchingForm($password, $user->getAuthPassword()) ?? $password;
                }

                $guardInstance->logoutOtherDevices($password);
            }
        }

        return $this->sessions->deleteOthersFor(user: $user, currentSessionId: $currentSessionId);
    }
}
