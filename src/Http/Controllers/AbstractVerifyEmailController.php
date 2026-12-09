<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers;

use Illuminate\Auth\Events\Verified;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Laravel\Fortify\Http\Requests\VerifyEmailRequest;

abstract class AbstractVerifyEmailController extends AbstractAuthController
{
    public function __construct(
        private \Illuminate\Contracts\Events\Dispatcher $events,
    ) {}

    public function __invoke(VerifyEmailRequest $request): mixed
    {
        $user = $this->authenticatedUser($request);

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
}
