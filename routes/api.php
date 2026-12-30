<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Http\Controllers\Api;

/*
|--------------------------------------------------------------------------
| REST API
|--------------------------------------------------------------------------
|
| These live in the headless core rather than in the frontend preset. An API-only or Filament
| consumer installs this package alone and gets a login endpoint with it, instead of having to
| pull in Blade scaffolding to obtain one -- which is what "headless core with full REST API
| support" has to mean for it to be true.
|
| A frontend package that would rather mount its own API sets laranail.authkit.api.enabled to
| false and registers it.
|
*/

if (! AuthKit::apiEnabled()) {
    return;
}

Route::prefix(AuthKit::apiPrefix())
    ->middleware(AuthKit::apiMiddleware())
    // Positional, not named: Route::name() resolves through RouteRegistrar::__call, which reads
    // $parameters[0]; a named argument leaves that slot empty and degrades to true.
    ->name(AuthKit::apiRouteNamePrefix())
    ->group(function (): void {
        // Every throttle here names its own limiter, registered by the provider and budgeted in
        // `laranail.authkit.throttles`; the name keeps each route's counter apart. A bare
        // `throttle:10,1` would not limit this route: for a guest `ThrottleRequests::resolveRequestSignature()` is
        // `sha1($route->getDomain() . '|' . $request->ip())` -- no route and no limit in it -- so
        // this throttle and the `api` group's share one counter, every guest route in the group
        // shares it too, and each request here spends two hits of it. Measured on the two-factor
        // challenge route before it moved to a named limiter: the *second* attempt answered 429
        // against a configured five.
        Route::post('/register', [Api\RegisterController::class, 'store'])
            ->middleware('throttle:laranail-authkit-register')
            ->name('register');

        Route::post('/login', [Api\LoginController::class, 'store'])
            ->middleware('throttle:laranail-authkit-login')
            ->name('login');

        // Registered unconditionally, unlike the management routes below.
        //
        // `Api\LoginController` asks `TwoFactorAuthentication::enabled()` and nothing else, so an
        // enrolled account is challenged whatever this flag says -- and with the flag's default of
        // false, a core-only install was answering 202 with a challenge token addressed to a route
        // that did not exist. Fail-closed rather than fail-open, so not a hole, but a dead end the
        // user could not escape. A challenge endpoint that refuses a bad code is not a feature to
        // switch off; what a feature switch should remove is the ability to enrol.
        Route::post('/two-factor/challenge', Api\TwoFactorChallengeController::class)
            ->middleware('throttle:laranail-authkit-two-factor-challenge')
            ->name('two-factor.challenge');

        if (AuthKit::twoFactorEnabled()) {
            Route::middleware([AuthKit::apiTokenMiddleware(), AuthKit::activeMiddleware(), AuthKit::unlockedMiddleware(), 'throttle:laranail-authkit-two-factor-management'])->group(function (): void {
                Route::get('/user/two-factor', [Api\TwoFactorManagementController::class, 'show'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:read'))
                    ->name('user-two-factor.show');
                Route::post('/user/two-factor', [Api\TwoFactorManagementController::class, 'begin'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:update-profile'))
                    ->name('user-two-factor.begin');
                Route::post('/user/two-factor/confirm', [Api\TwoFactorManagementController::class, 'confirm'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:update-profile'))
                    ->name('user-two-factor.confirm');
                Route::post('/user/two-factor/disable', [Api\TwoFactorManagementController::class, 'disable'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:update-profile'))
                    ->name('user-two-factor.disable');
                Route::post('/user/two-factor/recovery-codes', [Api\TwoFactorManagementController::class, 'regenerateRecoveryCodes'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:update-profile'))
                    ->name('user-two-factor.recovery-codes');
                Route::post('/user/two-factor/code', [Api\TwoFactorManagementController::class, 'sendCode'])
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-profile'), 'throttle:laranail-authkit-one-time-code-send'])
                    ->name('user-two-factor.send-code');
            });
        }

        if (AuthKit::passwordlessEnabled()) {
            // Both named limiters, for the reason the challenge route is: a bare `throttle:n,1`
            // beside the group's shares one counter and does not limit the route.
            Route::post('/passwordless/start', [Api\PasswordlessLoginController::class, 'start'])
                ->middleware('throttle:laranail-authkit-passwordless')
                ->name('passwordless.start');

            Route::post('/passwordless/verify', [Api\PasswordlessLoginController::class, 'verify'])
                ->middleware('throttle:laranail-authkit-passwordless')
                ->name('passwordless.verify');
        }

        // The signed-in account, presented as every other endpoint presents it. Behind the token
        // guard alone, not the two-factor gate: a client that must still enrol needs to read it.
        Route::get('/user', [Api\UserController::class, 'show'])
            ->middleware([AuthKit::apiTokenMiddleware(), AuthKit::activeMiddleware(), AuthKit::tokenAbilityMiddleware('user:read')])
            ->name('user.show');

        Route::middleware([AuthKit::apiTokenMiddleware(), AuthKit::activeMiddleware(), AuthKit::unlockedMiddleware(), 'throttle:laranail-authkit-password-confirmation'])->group(function (): void {
            Route::get('/user/confirm-password', [Api\ConfirmPasswordController::class, 'show'])
                ->middleware(AuthKit::tokenAbilityMiddleware('user:read'))
                ->name('user-confirm-password.show');
            Route::post('/user/confirm-password', [Api\ConfirmPasswordController::class, 'store'])
                // Either capability: profile and email changes need a confirmation too.
                ->middleware(AuthKit::tokenAbilityMiddleware('user:update-password|user:update-profile'))
                ->name('user-confirm-password.store');
            Route::post('/user/confirm-password/code', [Api\ConfirmPasswordController::class, 'sendCode'])
                ->middleware([AuthKit::tokenAbilityMiddleware('user:update-password|user:update-profile'), 'throttle:laranail-authkit-one-time-code-send'])
                ->name('user-confirm-password.code');
        });

        // Sanctum's tokens only: another driver keeps its tokens elsewhere and manages them itself.
        if (AuthKit::tokenDriver() === 'sanctum') {
            Route::middleware([...AuthKit::accountMiddleware(), 'throttle:laranail-authkit-token-management'])->group(function (): void {
                Route::get('/user/tokens', [Api\TokenController::class, 'index'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:read'))
                    ->name('user-tokens.index');
                // Declared before `{token}`, which is numeric only, so `others` never reads as an id.
                Route::delete('/user/tokens/others', [Api\TokenController::class, 'destroyOthers'])
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-password'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                    ->name('user-tokens.destroy-others');
                Route::delete('/user/tokens/{token}', [Api\TokenController::class, 'destroy'])
                    ->whereNumber('token')
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:update-password'))
                    ->name('user-tokens.destroy');
            });
        }

        Route::middleware([...AuthKit::accountMiddleware(), 'throttle:laranail-authkit-session-management'])->group(function (): void {
            Route::get('/user/sessions', [Api\BrowserSessionController::class, 'index'])
                ->middleware(AuthKit::tokenAbilityMiddleware('user:read'))
                ->name('user-sessions.index');
            Route::delete('/user/sessions/others', [Api\BrowserSessionController::class, 'destroyOthers'])
                ->middleware(AuthKit::tokenAbilityMiddleware('user:update-password'))
                ->name('user-sessions.destroy-others');
            Route::delete('/user/sessions', [Api\BrowserSessionController::class, 'destroy'])
                ->middleware([AuthKit::tokenAbilityMiddleware('user:update-password'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                ->name('user-sessions.destroy');
        });

        if (AuthKit::hasFeature('passkeys')) {
            // The browser's passkey routes belong to the preset (or an application mounting Fortify's
            // routes explicitly); these are the token client's. Options are a POST because they
            // create server state: the ceremony a client completes next.
            Route::middleware('throttle:laranail-authkit-passkey-login')->group(function (): void {
                Route::post('/passkeys/login/options', [Api\PasskeyLoginController::class, 'options'])->name('passkeys-login.options');
                Route::post('/passkeys/login', [Api\PasskeyLoginController::class, 'store'])->name('passkeys-login.store');
            });

            Route::middleware([...AuthKit::accountMiddleware(), 'throttle:laranail-authkit-passkey-management'])->group(function (): void {
                Route::get('/user/passkeys', [Api\PasskeyController::class, 'index'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:read'))
                    ->name('user-passkeys.index');
                Route::post('/user/passkeys/options', [Api\PasskeyController::class, 'options'])
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-password'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                    ->name('user-passkeys.options');
                Route::post('/user/passkeys', [Api\PasskeyController::class, 'store'])
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-password'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                    ->name('user-passkeys.store');
                Route::patch('/user/passkeys/{passkey}', [Api\PasskeyController::class, 'update'])
                    ->whereNumber('passkey')
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:update-password'))
                    ->name('user-passkeys.update');
                Route::delete('/user/passkeys/{passkey}', [Api\PasskeyController::class, 'destroy'])
                    ->whereNumber('passkey')
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-password'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                    ->name('user-passkeys.destroy');
            });
        }

        // Lock without signing out. Not behind the unlocked middleware: a locked client must be
        // able to ask whether it is locked, and to unlock.
        Route::middleware([AuthKit::apiTokenMiddleware(), 'throttle:laranail-authkit-session-lock'])->group(function (): void {
            Route::get('/user/lock', [Api\SessionLockController::class, 'show'])
                ->middleware(AuthKit::tokenAbilityMiddleware('user:read'))
                ->name('user-lock.show');
            Route::post('/user/lock', [Api\SessionLockController::class, 'store'])
                ->middleware(AuthKit::tokenAbilityMiddleware('user:update-password'))
                ->name('user-lock.store');
            Route::post('/user/unlock', [Api\SessionLockController::class, 'unlock'])
                ->middleware(AuthKit::tokenAbilityMiddleware('user:update-password'))
                ->name('user-lock.unlock');
            // A locked client cannot reach the confirmation routes, so it asks for its code here.
            Route::post('/user/unlock/code', [Api\ConfirmPasswordController::class, 'sendCode'])
                ->middleware([AuthKit::tokenAbilityMiddleware('user:update-password'), 'throttle:laranail-authkit-one-time-code-send'])
                ->name('user-lock.code');
        });

        Route::post('/logout', Api\LogoutController::class)
            // No ability: a credential may always revoke itself.
            ->middleware(AuthKit::apiTokenMiddleware())
            ->name('logout');

        // CheckEmailExistsController ships with no route, exactly as it did before this move.
        // Exposing an endpoint that answers whether an address is registered is a user-enumeration
        // decision, not a refactor, so it stays unrouted until someone makes it deliberately.

        if (AuthKit::hasFeature('email-verification')) {
            Route::post('/email/verification-notification', [Api\EmailVerificationNotificationController::class, 'store'])
                ->middleware([AuthKit::apiTokenMiddleware(), AuthKit::activeMiddleware(), AuthKit::unlockedMiddleware(), AuthKit::tokenAbilityMiddleware('user:update-profile'), 'throttle:laranail-authkit-verification-send'])
                ->name('verification.send');

            Route::post('/email/verification-code', [Api\EmailVerificationCodeController::class, 'store'])
                ->middleware([AuthKit::apiTokenMiddleware(), AuthKit::activeMiddleware(), AuthKit::unlockedMiddleware(), AuthKit::tokenAbilityMiddleware('user:update-profile'), 'throttle:laranail-authkit-verification-send'])
                ->name('verification.code.send');

            Route::post('/email/verify/code', [Api\EmailVerificationCodeController::class, 'verify'])
                ->middleware([AuthKit::apiTokenMiddleware(), AuthKit::activeMiddleware(), AuthKit::unlockedMiddleware(), AuthKit::tokenAbilityMiddleware('user:update-profile'), 'throttle:laranail-authkit-verification-verify'])
                ->name('verification.code.verify');

            Route::get('/email/verify/{id}/{hash}', Api\VerifyEmailController::class)
                ->middleware([AuthKit::apiTokenMiddleware(), AuthKit::activeMiddleware(), AuthKit::unlockedMiddleware(), AuthKit::tokenAbilityMiddleware('user:update-profile'), 'signed', 'throttle:laranail-authkit-verification-verify'])
                ->name('verification.verify');
        }

        if (AuthKit::hasFeature('reset-passwords')) {
            Route::post('/forgot-password', [Api\PasswordResetLinkController::class, 'store'])
                ->middleware('throttle:laranail-authkit-password-email')
                ->name('password.email');

            Route::post('/reset-password', [Api\NewPasswordController::class, 'store'])
                ->middleware('throttle:laranail-authkit-password-reset')
                ->name('password.update');
        }

        if (AuthKit::hasFeature('update-passwords')) {
            Route::put('/user/password', [Api\UpdatePasswordController::class, 'update'])
                ->middleware([...AuthKit::accountMiddleware(), AuthKit::tokenAbilityMiddleware('user:update-password')])
                ->name('user-password.update');

            // When the password changed and whether a change is due, for an account page.
            Route::get('/user/password', [Api\PasswordStatusController::class, 'show'])
                ->middleware([...AuthKit::accountMiddleware(), AuthKit::tokenAbilityMiddleware('user:read')])
                ->name('user-password.show');
        }

        if (AuthKit::hasFeature('delete-account')) {
            Route::delete('/user', Api\DeleteAccountController::class)
                ->middleware([...AuthKit::accountMiddleware(), AuthKit::tokenAbilityMiddleware('user:update-password'), 'throttle:laranail-authkit-account-deletion'])
                ->name('user.destroy');
        }

        if (AuthKit::hasFeature('update-profile-information')) {
            Route::middleware([...AuthKit::accountMiddleware(), 'throttle:laranail-authkit-email-change'])->group(function (): void {
                Route::get('/user/email-change', [Api\EmailChangeController::class, 'show'])
                    ->middleware(AuthKit::tokenAbilityMiddleware('user:read'))
                    ->name('user-email-change.show');
                Route::post('/user/email-change', [Api\EmailChangeController::class, 'store'])
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-profile'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                    ->name('user-email-change.store');
                Route::match(['get', 'post'], '/user/email-change/verify', [Api\EmailChangeController::class, 'verify'])
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-profile'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                    ->name('user-email-change.verify');
                Route::delete('/user/email-change', [Api\EmailChangeController::class, 'destroy'])
                    ->middleware([AuthKit::tokenAbilityMiddleware('user:update-profile'), Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE])
                    ->name('user-email-change.destroy');
            });

            // Deliberately the *same* key as the email-change routes above, not a copy-paste.
            // `UpdateProfileInformationRequest` accepts `email`, so this endpoint can change the
            // address too; a counter of its own would let a caller spend the email-change budget
            // here and then spend it again there. `tests/Architecture/RouteThrottleTest.php`
            // carries this as its one declared key share, with this reason.
            Route::put('/user/profile-information', [Api\UpdateProfileInformationController::class, 'update'])
                ->middleware([
                    ...AuthKit::accountMiddleware(),
                    AuthKit::tokenAbilityMiddleware('user:update-profile'),
                    'throttle:laranail-authkit-email-change',
                    Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider::PASSWORD_CONFIRMED_MIDDLEWARE,
                ])
                ->name('user-profile-information.update');

            // The handle, when it may next change and when it changed before, for an account page.
            // Under the same feature as the endpoint that changes it: a page that cannot change the
            // username has nothing to do with this.
            Route::get('/user/username', [Api\UsernameStatusController::class, 'show'])
                ->middleware([...AuthKit::accountMiddleware(), AuthKit::tokenAbilityMiddleware('user:read')])
                ->name('user-username.show');
        }
    });
