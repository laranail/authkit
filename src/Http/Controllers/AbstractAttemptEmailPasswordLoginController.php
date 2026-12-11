<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers;

use Illuminate\Http\Request;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Enums\AuthStatus;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Simtabi\Laranail\AuthKit\Contracts\LoginUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\AttemptEmailPasswordLoginInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\AttemptEmailPasswordLoginRequest;

abstract class AbstractAttemptEmailPasswordLoginController extends AbstractAuthController
{
    public function store(
        AttemptEmailPasswordLoginRequest $request,
        AttemptEmailPasswordLoginInterface $attemptAction,
        LoginUserInterface $loginAction,
    ): mixed {
        $result = $attemptAction->execute(
            request: $request,
            guard: $this->guard(),
        );

        // One pipeline, whatever the caller accepts. The representation is chosen in `passed()`,
        // `failed()` and `throttled()`, after the attempt has been acted on -- never before it.
        // Negotiating first is how this controller came to answer `200 passed` to a JSON caller
        // without establishing a session or reaching the subclass hook that gates two-factor.
        // Laravel's own Fortify has the same shape: `AuthenticatedSessionController::store()` runs
        // the whole login pipeline and only then returns `app(LoginResponse::class)`, whose
        // `toResponse()` is the single place that asks `wantsJson()`.
        return match ($result->status) {
            AuthStatus::Passed      => $this->handlePassed(request: $request, result: $result, loginAction: $loginAction),
            AuthStatus::Failed      => $this->failed(request: $request, result: $result),
            AuthStatus::Throttled   => $this->throttled(request: $request, result: $result),
            AuthStatus::Locked      => $this->locked(request: $request, result: $result),
            AuthStatus::Unconfirmed => $this->unconfirmed(request: $request, result: $result),
        };
    }

    protected function handlePassed(Request $request, AuthResult $result, LoginUserInterface $loginAction): mixed
    {
        $loginAction->execute(
            user: $result->user,
            guard: $this->guard(),
            remember: $request->boolean(key: 'remember'),
        );

        return $this->passed(request: $request, result: $result);
    }

    protected function passed(Request $request, AuthResult $result): mixed
    {
        if ($request->expectsJson()) {
            return $this->jsonResponse(status: 'passed', data: ['user' => $result->user === null ? null : $this->presentUser($result->user)]);
        }

        return redirect()->intended(default: AuthKit::afterLoginRedirect());
    }

    /**
     * Repopulate and report the error against the field the identifier was posted in, so a form
     * configured for usernames does not lose its input and show its error on an absent `email`.
     */
    protected function failed(Request $request, AuthResult $result): mixed
    {
        if ($request->expectsJson()) {
            return $this->failedResponse($result);
        }

        // Read after the JSON return, which does not use it.
        $field = AuthKit::loginField();

        return redirect()->back()
            ->withInput(input: $request->only(keys: [$field, 'remember']))
            ->withErrors(provider: [$field => __('laranail/authkit::messages.invalid_credentials')]);
    }

    /**
     * The password was right and the address is unproven, with `login.require_verified_email` on.
     *
     * Reported against the field the identifier was posted in, as `failed()` does, so a form
     * configured for usernames keeps its input and shows the message where the reader is looking.
     * The message says what to do -- read the email -- rather than that the credentials were wrong,
     * which they were not.
     */
    protected function unconfirmed(Request $request, AuthResult $result): mixed
    {
        if ($request->expectsJson()) {
            return $this->unconfirmedResponse($result);
        }

        $field = AuthKit::loginField();

        return redirect()->back()
            ->withInput(input: $request->only(keys: [$field, 'remember']))
            ->withErrors(provider: [$field => __('laranail/authkit::messages.email_unconfirmed')]);
    }

    protected function unconfirmedResponse(AuthResult $result): \Illuminate\Http\JsonResponse
    {
        // 403, as the framework's `verified` middleware answers for an unproven address, and for
        // the same reason: the credentials were accepted and the one thing missing is the proof.
        // Never 401, which a client reads as "those credentials were wrong".
        return $this->jsonResponse(status: 'email_unconfirmed', data: [
            'message' => __('laranail/authkit::messages.email_unconfirmed'),

            // Whether this attempt sent one, so a client can say "check your email" rather than
            // "we have sent another"; and when the next one may be sent, which is about the mail
            // and never about retrying the sign-in -- that is not throttled by this refusal.
            'verification_sent'   => $result->verificationSent,
            'resend_available_in' => $result->resendAvailableInSeconds,
        ], code: 403)->header('Cache-Control', 'no-store');
    }

    protected function locked(Request $request, AuthResult $result): mixed
    {
        if ($request->expectsJson()) {
            return $this->lockedResponse($result);
        }

        abort(429, $this->lockedMessage($result), $this->lockedUntilReset($result) ? [] : [
            'Retry-After' => (string) $result->retryAfterSeconds,
        ]);
    }

    protected function lockedResponse(AuthResult $result): \Illuminate\Http\JsonResponse
    {
        $untilReset = $this->lockedUntilReset($result);

        $response = $this->jsonResponse(status: 'locked', data: [
            'message' => $this->lockedMessage($result),
            // Null when only a password reset lifts the lock: there is no time to wait for.
            'retry_after' => $untilReset ? null : $result->retryAfterSeconds,
        ], code: 429)->header('Cache-Control', 'no-store');

        return $untilReset ? $response : $response->header('Retry-After', (string) $result->retryAfterSeconds);
    }

    protected function throttled(Request $request, AuthResult $result): mixed
    {
        if ($request->expectsJson()) {
            return $this->throttledResponse($result);
        }

        abort(code: 429, message: __('laranail/authkit::messages.too_many_attempts'), headers: [
            'Retry-After' => (string) $result->retryAfterSeconds,
        ]);
    }

    /**
     * The one source for the failed-login envelope, for every caller and every subclass.
     *
     * Named rather than inline so a subclass can change the body without re-implementing the
     * dispatch around it. `Api\LoginController` read an inline copy of this shape until the
     * envelopes were unified; the copy is gone and both now read this method.
     */
    protected function failedResponse(AuthResult $result): \Illuminate\Http\JsonResponse
    {
        return $this->jsonResponse(
            status: 'failed',
            data: ['message' => __('laranail/authkit::messages.invalid_credentials')],
            code: 422,
        );
    }

    /**
     * The one source for the throttled envelope, and the only place its headers are set.
     *
     * `Retry-After` carries `RateLimiter::availableIn()`, which is what produced
     * `AuthResult::retryAfterSeconds` and is the same call Laravel's own `ThrottleRequests` uses
     * for this header. RFC 6585 makes the header a MAY rather than a requirement, so it is here for
     * consistency with `lockedResponse()` and because a client cannot otherwise know when to retry.
     *
     * `Cache-Control: no-store` is the requirement: RFC 6585 section 4 says a 429 "MUST NOT be
     * stored by a cache". `lockedResponse()` has always set it on its own 429 and this path did not,
     * which is the half of the inconsistency that was actually normative.
     */
    protected function throttledResponse(AuthResult $result): \Illuminate\Http\JsonResponse
    {
        return $this->jsonResponse(
            status: 'throttled',
            data: ['retry_after' => $result->retryAfterSeconds],
            code: 429,
        )->header('Retry-After', (string) $result->retryAfterSeconds)
            ->header('Cache-Control', 'no-store');
    }

    private function lockedUntilReset(AuthResult $result): bool
    {
        return $result->retryAfterSeconds === \Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface::UNTIL_RESET;
    }

    private function lockedMessage(AuthResult $result): string
    {
        return $this->lockedUntilReset($result)
            ? __('laranail/authkit::messages.account_locked_until_reset')
            : __('laranail/authkit::messages.account_locked', ['seconds' => $result->retryAfterSeconds]);
    }
}
