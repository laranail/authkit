<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Support\SingleUseLock;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\AuthKit\Services\TwoFactorChallenges;
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Exceptions\SingleUseLockException;
use Simtabi\Laranail\AuthKit\Contracts\IssueTokenForUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;

final class TwoFactorChallengeController
{
    public function __construct(
        private \Illuminate\Contracts\Cache\Repository $cache,
        private SingleUseLock $singleUseLock,
        private AccountLockoutInterface $lockout,
        private LoginRiskAssessorInterface $risk,
        private UserPresenterInterface $presenter,
        private Repository $config,
    ) {}

    public function __invoke(
        Request $request,
        TwoFactorAuthenticationInterface $twoFactor,
        IssueTokenForUserInterface $issuer,
        OneTimeCodeLimitsInterface $limits,
    ): JsonResponse {
        $validated = $request->validate([
            'challenge_token' => ['required', 'string', 'size:64'],
            // A bound on the shape, not the method's own rules. This edge cannot know the method:
            // the user is resolved only after the challenge token is read from the cache below.
            // The former `min:6|max:21` was a union of the authenticator's six and a recovery
            // code's twenty-one, and a configured channel length outside that was rejected before
            // anything looked at it. What bounds guessing is the store's attempt budget, this
            // challenge's attempt cap, the route throttle and the per-account limiter -- never a
            // length filter. Printable ASCII with spaces, because a code is often typed as
            // "123 456"; the method's check strips them.
            'code' => ['required', 'string', 'min:1', 'max:64', 'regex:/^[\x20-\x7e]+$/'],
        ]);

        $key = TwoFactorChallenges::keyFor($validated['challenge_token']);

        $consume = function () use ($key, $validated, $twoFactor, $issuer, $limits, $request): JsonResponse {
            $challenge = $this->cache->get($key);

            if (! is_array($challenge) || ! isset($challenge['user_id'], $challenge['guard'])) {
                throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.challenge_expired')]);
            }

            if ((int) ($challenge['attempts'] ?? 0) >= $this->maxChallengeAttempts()) {
                $this->cache->forget($key);

                throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.challenge_expired')]);
            }

            $model = UserModelResolver::resolve($challenge['guard']);
            $user = $model::query()->find($challenge['user_id']);
            // Proved against a password that has since been replaced: sign in again.
            if ($user !== null && isset($challenge['password'])
                && ! hash_equals((string) $challenge['password'], TwoFactorChallenges::passwordDigest($user))) {
                $this->cache->forget($key);

                throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.challenge_expired')]);
            }

            if ($user !== null) {
                $this->lockout->assertUnlocked($user, $challenge['guard']);
                // Keyed on the account, outside the code row. Issuing a new code resets the store's
                // own attempt counter, so without this a resend would hand out a fresh budget of
                // guesses without limit -- and the route throttle is per-IP, which does not bound
                // it either.
                $limits->assertCanVerify($user);
            }

            if ($user === null || ! $twoFactor->verifyChallenge($user, $validated['code'], (string) $challenge['guard'])) {
                // Stored on the challenge row itself, so every caller address shares one count
                // and the token is invalidated once its own allowance is spent.
                $this->recordChallengeFailure($key, $challenge);

                if ($user !== null) {
                    $limits->recordVerifyFailure($user);

                    // The shared verification seam already recorded this failure against the
                    // account lockout counter; reading it lets the request answer with the lockout
                    // refusal on the attempt that reached the threshold.
                    $remaining = $this->lockout->retryAfter($user, (string) $challenge['guard']);
                    if ($remaining > 0) {
                        throw $this->lockout->lockedException($remaining);
                    }
                }

                throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_verification_code')]);
            }

            $this->cache->forget($key);
            $limits->clearVerifyFailures($user);
            $token = $issuer->execute(user: $user, name: 'api-login', twoFactorVerified: true);
            // The one place a two-factor API sign-in completes, whether it began with a password or
            // with a code, so it is recorded here and nowhere earlier.
            $this->risk->record($user, (string) $challenge['guard'], $request->ip(), $request->userAgent(), successful: true);

            return response()->json([
                'status' => 'success',
                'data'   => ['token' => $token->token, 'user' => $this->presenter->present($token->user)],
            ])->header('Cache-Control', 'no-store');
        };

        try {
            $store = $this->singleUseLock->providerFor($this->cache);
        } catch (SingleUseLockException) {
            // Fail closed without a 500: no session or token is issued and the challenge is left
            // unconsumed. The doctor reports the misconfigured cache store to the operator.
            return response()->json([
                'status'  => 'error',
                'message' => __('laranail/authkit::messages.two_factor_unavailable'),
            ], 503)->header('Cache-Control', 'no-store');
        }

        // Not every cache store can lock -- apc, session and storage cannot. By default a lockless
        // store is refused above rather than running the read/verify/forget sequence unlocked,
        // where two concurrent submissions could both complete one challenge. With the explicit
        // `single_use.require_lock=false` opt-out, `providerFor()` returns null and this runs the
        // documented unlocked fallback.
        if ($store === null) {
            return $consume();
        }

        try {
            return $store->lock($key . ':lock', 10)->block(5, $consume);
        } catch (LockTimeoutException) {
            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.challenge_processing')]);
        }
    }

    private function maxChallengeAttempts(): int
    {
        return max(1, (int) $this->config->get('laranail.authkit.two_factor.challenge_max_attempts', 5));
    }

    /** @param array<string, mixed> $challenge */
    private function recordChallengeFailure(string $key, array $challenge): void
    {
        $attempts = (int) ($challenge['attempts'] ?? 0) + 1;

        if ($attempts >= $this->maxChallengeAttempts()) {
            $this->cache->forget($key);

            return;
        }

        $challenge['attempts'] = $attempts;

        $expiresAt = $challenge['expires_at'] ?? null;
        $expiresAt = is_numeric($expiresAt)
            ? (int) $expiresAt
            : now()->getTimestamp() + max(1, (int) $this->config->get('laranail.authkit.two_factor.challenge_expiration_minutes', 5)) * 60;

        $challenge['expires_at'] = $expiresAt;
        $this->cache->put($key, $challenge, now()->addSeconds(max(1, $expiresAt - now()->getTimestamp())));
    }
}
