<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Throwable;
use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Simtabi\Laranail\AuthKit\Services;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Enums\AuthStatus;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeLimits;
use Simtabi\Laranail\AuthKit\Contracts\LoginUserInterface;
use Simtabi\Laranail\AuthKit\Services\TwoFactorAuthentication;
use Simtabi\Laranail\AuthKit\Contracts\IssueTokenForUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\AttemptEmailPasswordLoginInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\AttemptEmailPasswordLoginRequest;
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractAttemptEmailPasswordLoginController;

class LoginController extends AbstractAttemptEmailPasswordLoginController
{
    public function __construct(
        private IssueTokenForUserInterface $issuer,
        private \Illuminate\Contracts\Config\Repository $config,
        private \Illuminate\Contracts\Cache\Repository $cache,
        private TwoFactorAuthentication $twoFactor,
        private OneTimeCodeLimits $limits,
        private Services\TwoFactorChallenges $challenges,
    ) {}

    public function store(
        AttemptEmailPasswordLoginRequest $request,
        AttemptEmailPasswordLoginInterface $attemptAction,
        LoginUserInterface $loginAction,
    ): JsonResponse {
        $result = $attemptAction->execute(
            request: $request,
            guard: $this->guard(),
        );

        return match ($result->status) {
            AuthStatus::Locked    => $this->lockedResponse($result),
            AuthStatus::Passed    => $this->apiPassed(result: $result),
            AuthStatus::Failed    => $this->failedResponse($result),
            AuthStatus::Throttled => $this->throttledResponse($result),
        };
    }

    /**
     * The one caller of `passed()` that exists, so its behaviour can be pinned.
     *
     * `passed()` is protected and unreachable through this controller's routes, which is how an
     * undefined variable inside it survived a suite run. A test cannot reach it without either
     * reflection, which passes even when the signature changes, or a seam. This is the seam, and it
     * is the narrowest one: it forwards and nothing more.
     *
     * @internal Not part of the package's API. Present so `ApiLoginDispatchTest` can reach `passed()`.
     */
    public function passedForTest(Request $request, AuthResult $result): JsonResponse
    {
        return $this->passed(request: $request, result: $result);
    }

    protected function guard(): string
    {
        return AuthKit::guard();
    }

    protected function apiPassed(AuthResult $result): JsonResponse
    {
        $user = $result->authenticated();
        // Enrolment is the authority, not a config flag. `laranail.authkit.two_factor.enabled`
        // is written by the preset at register time from Fortify's feature list, so its value
        // depends on provider registration order -- and with it in this condition a user with
        // TOTP enrolled and confirmed was issued a token on the password alone whenever that
        // ordering came out false. `authkit-preset`'s browser login has always asked the service
        // and nothing else; this matches it. The flag still gates the enrolment and challenge
        // endpoints, which is what a feature switch should do.
        if ($this->twoFactor->enabled($user)) {
            // One implementation of this, shared with sign-in by code, so the two cannot drift into
            // different cache namespaces and leave one of them issuing tokens the challenge
            // endpoint reports as expired.
            $data = $this->challenges->issue($user, $this->guard())
                + ['method' => $this->methodFor($user)];

            // Sending comes after the challenge is cached, never before: a delivery failure must
            // not stop the challenge existing, and this branch issues no token on any path, so a
            // failure here fails closed by construction. The channel keys are absent rather than
            // null for TOTP, where nothing is sent.
            return $this->jsonResponse(status: 'mfa_required', data: $data + $this->sendChallengeCode($user), code: 202)
                ->header('Cache-Control', 'no-store');
        }

        $tokenResult = $this->issuer->execute(
            user: $user,
            name: 'api-login',
        );

        return $this->jsonResponse(status: 'success', data: [
            'token' => $tokenResult->token,
            'user'  => $tokenResult->user,
        ])->header('Cache-Control', 'no-store');
    }

    /**
     * The parent's dispatch seam, which this controller's own `store()` never routes to.
     *
     * `store()` is overridden here and answers all four statuses itself, so this method is
     * unreachable through the shipped routes -- which is why an undefined variable inside it once
     * survived a full suite run. It is kept because a consumer subclass that does not override
     * `store()` reaches it through the parent, and that is exactly the caller who must not be
     * handed the body this method used to have: it minted a token unconditionally, with no
     * two-factor gate and no `Cache-Control: no-store`, so an account with a confirmed factor
     * would have been issued a token on the password alone.
     *
     * It now forwards to `apiPassed()`, the live handler, so reaching it is safe rather than a
     * hole. `ApiLoginDispatchTest` pins that.
     *
     * All three dispatch seams now forward to the live handlers, so none of them is deprecated any
     * more: the tag was there because they answered shapes the live path did not.
     */
    protected function passed(Request $request, AuthResult $result): JsonResponse
    {
        return $this->apiPassed(result: $result);
    }

    /**
     * The parent's dispatch seam, unreachable here for the same reason as `passed()`.
     *
     * It answered `{"status", "message"}` where the live path answers `jsonResponse()`'s
     * `{"status", "data": {"message"}}`. Both now come from `failedResponse()`, so a consumer
     * subclass reaching this through the parent gets the same body the shipped routes return.
     *
     * This is a breaking change for anyone who was reading the old top-level `message`, and it is
     * a deliberate one -- see UPGRADING.md.
     */
    protected function failed(Request $request, AuthResult $result): JsonResponse
    {
        return $this->failedResponse($result);
    }

    /**
     * The parent's dispatch seam, unreachable here, and the one that diverged furthest.
     *
     * It answered a top-level `retry_after_seconds` and a `message` the live path never sent; the
     * live path answers `data.retry_after`. Both now come from `throttledResponse()`.
     *
     * The dropped `message` is the part worth noticing: no caller of the shipped routes has ever
     * received it, because this method is unreachable through them. Only a subclass reaching the
     * parent saw it, and that is the break UPGRADING.md describes.
     */
    protected function throttled(Request $request, AuthResult $result): JsonResponse
    {
        return $this->throttledResponse($result);
    }

    /**
     * The one source for the failed-login envelope, for `store()` and for `failed()` alike.
     *
     * Named rather than inline in the match, so the dispatch seam and the live path cannot answer
     * different shapes again. That divergence is what this pair of methods existed to demonstrate.
     */
    protected function failedResponse(AuthResult $result): JsonResponse
    {
        return $this->jsonResponse(
            status: 'failed',
            data: ['message' => __('laranail/authkit::messages.invalid_credentials')],
            code: 422,
        );
    }

    /** The one source for the throttled envelope, for `store()` and for `throttled()` alike. */
    protected function throttledResponse(AuthResult $result): JsonResponse
    {
        return $this->jsonResponse(
            status: 'throttled',
            data: ['retry_after' => $result->retryAfterSeconds],
            code: 429,
        );
    }

    /**
     * Kept as this controller's own seam, now forwarding: the column is the service's to read.
     *
     * It duplicated `TwoFactorManagementController::show()`'s inline unwrapping and read a property
     * `Authenticatable` does not declare. The surface is unchanged for every caller here.
     */
    private function methodFor(\Illuminate\Contracts\Auth\Authenticatable $user): string
    {
        return $this->twoFactor->methodFor($user)->value;
    }

    /**
     * @return array{destination_hint?: string, code_expires_in?: int, resend_available_in?: int}
     */
    private function sendChallengeCode(\Illuminate\Contracts\Auth\Authenticatable $user): array
    {
        $method = TwoFactorMethod::tryFrom($this->methodFor($user));

        if ($method !== TwoFactorMethod::EMAIL && $method !== TwoFactorMethod::SMS) {
            return [];
        }

        try {
            $this->limits->assertCanSend($user, OneTimeCodePurpose::TwoFactorChallenge);
            $hint = $this->twoFactor->sendCode($user, OneTimeCodePurpose::TwoFactorChallenge);
            $this->limits->recordSend($user, OneTimeCodePurpose::TwoFactorChallenge);
        } catch (Throwable) {
            // A send that is refused or fails still leaves a usable challenge: an outstanding code
            // may already be live, and a recovery code always completes it. Reporting the reason
            // here would tell an unauthenticated caller about the account's delivery state, and
            // `OneTimeCodeDeliveryFailed` has already carried it to the application's listeners.
            return [];
        }

        return [
            'destination_hint'    => $hint,
            'code_expires_in'     => (int) $this->config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
            'resend_available_in' => (int) $this->config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60),
        ];
    }
}
