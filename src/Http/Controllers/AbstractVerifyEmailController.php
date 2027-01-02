<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers;

use Illuminate\Auth\Events\Verified;
use Illuminate\Contracts\Events\Dispatcher;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Illuminate\Contracts\Auth\Authenticatable;
use Laravel\Fortify\Http\Requests\VerifyEmailRequest;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Simtabi\Laranail\AuthKit\Http\Requests\SharedAccountVerifyEmailRequest;

abstract class AbstractVerifyEmailController extends AbstractAuthController
{
    public function __construct(
        private Dispatcher $events,
    ) {}

    public function __invoke(SharedAccountVerifyEmailRequest $request): mixed
    {
        $user = $this->account($this->authenticatedUser($request));

        if ($user->hasVerifiedEmail()) {
            return $this->verifiedResponse($request, alreadyVerified: true);
        }

        if ($user->markEmailAsVerified()) {
            $this->events->dispatch(new Verified($user));
        }

        return $this->verifiedResponse($request, alreadyVerified: false);
    }

    protected function verifiedResponse(VerifyEmailRequest $request, bool $alreadyVerified): mixed
    {
        if ($request->expectsJson()) {
            return $this->jsonResponse(status: 'passed', data: ['message' => __('laranail/authkit::messages.email_verified')]);
        }

        return redirect()->intended(AuthKit::afterEmailVerificationRedirect());
    }

    /** The signed-in account, as the class that has `MustVerifyEmail` when its own does not. */
    private function account(Authenticatable $user): Authenticatable
    {
        $subject = EmailVerification::subject($user);

        return $subject instanceof Authenticatable ? $subject : $user;
    }
}
