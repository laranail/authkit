<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use NoDiscard;
use Illuminate\Http\Request;
use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Auth\UserProvider;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Enums\AuthStatus;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\AttemptEmailPasswordLoginInterface;

class AttemptEmailPasswordLogin implements AttemptEmailPasswordLoginInterface
{
    public function __construct(
        private AuthFactory $auth,
        private RateLimiter $limiter,
        private AccountLockoutInterface $lockout,
        private \Illuminate\Contracts\Config\Repository $config,
        private \Illuminate\Contracts\Events\Dispatcher $events,
        private \Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface $risk,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface $passwords,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface $passwordChanges,
    ) {}

    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function execute(Request $request, string $guard): AuthResult
    {
        $identifier = (string) $request->input(AuthKit::loginField());
        $password = (string) $request->input('password');
        $ip = $request->ip();

        $key = 'login:' . $guard . ':' . mb_strtolower(string: $identifier) . ':' . ($ip ?? '_');
        $maxAttempts = (int) $this->config->get(key: 'laranail.authkit.rate_limit.max_attempts', default: 5);
        $decaySeconds = (int) $this->config->get(key: 'laranail.authkit.rate_limit.decay_minutes', default: 1) * 60;

        if ($this->limiter->tooManyAttempts(key: $key, maxAttempts: $maxAttempts)) {
            $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\AuthenticationFailed($guard, 'throttled'));

            return AuthResult::throttled(retryAfterSeconds: $this->limiter->availableIn(key: $key));
        }

        $result = $this->retrieve(
            provider: $this->auth->guard(name: $guard)->getProvider(),
            identifier: $identifier,
            password: $password,
            guard: $guard,
            ip: $ip,
            userAgent: $request->userAgent(),
        );

        if ($result->isPassed()) {
            $this->limiter->clear(key: $key);
        } else {
            $this->limiter->hit(key: $key, decaySeconds: $decaySeconds);
            $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\AuthenticationFailed(
                $guard,
                $result->status === AuthStatus::Locked ? 'locked' : 'invalid_credentials',
            ));
        }

        return $result;
    }

    /**
     * Resolve the identifier against each configured column, in order, and return the first
     * unlocked account whose password also matches.
     *
     * One single-column lookup per identifier rather than one `or` query. `EloquentUserProvider`
     * would accept a closure credential expressing the `or`, but `DatabaseUserProvider` and any
     * provider an application has substituted need not -- and going through the provider at all
     * is pointless if the call only works for one of them.
     *
     * The password is checked per candidate rather than only against the first account found, so
     * a username that happens to equal another account's address does not lock its owner out.
     * Lock checks precede password hashing, and failures are recorded only when no candidate
     * can authenticate.
     */
    private function retrieve(UserProvider $provider, string $identifier, string $password, string $guard, ?string $ip, ?string $userAgent): AuthResult
    {
        $candidates = [];
        $retryAfter = 0;
        foreach (AuthKit::loginIdentifiers() as $column) {
            $credentials = [$column => $identifier, 'password' => $password];
            $user = $provider->retrieveByCredentials($credentials);
            if ($user === null) {
                continue;
            }
            $key = $this->lockout->keyFor($user, $guard);
            if (isset($candidates[$key])) {
                continue;
            }
            $candidates[$key] = $user;
            $remaining = $this->lockout->retryAfter($user, $guard);
            if ($remaining > 0) {
                $retryAfter = max($retryAfter, $remaining);

                continue;
            }
            // With `passwords.normalize_unicode` off this is `validateCredentials()` and nothing
            // more; with it on, a hash of the password as typed is moved onto the normalised form.
            if ($this->passwords->signInForm($provider, $user, $credentials) !== null) {
                $remaining = $this->lockout->recordSuccess($user, $guard);
                if ($remaining === 0) {
                    $this->passwordChanges->flagIfBreached($user, $password);

                    return AuthResult::passed($user);
                }
                $retryAfter = max($retryAfter, $remaining);
            }
        }

        if ($retryAfter > 0) {
            return AuthResult::locked($retryAfter);
        }
        // Count only a fully failed lookup: a successful username/email collision must not
        // penalize the other candidate, and aliases resolving to the same account count once.
        // Risk scoring is fed here too: nothing on this path fires `Illuminate\Auth\Events\Failed`,
        // so the provider's listener never saw a failed password from this action -- on the API or
        // on the package's own web controller. Recorded per account, as the lockout counter is.
        foreach ($candidates as $user) {
            $retryAfter = max($retryAfter, $this->lockout->recordFailure($user, $guard));
            $this->risk->record($user, $guard, $ip, $userAgent, successful: false);
        }

        return $retryAfter > 0 ? AuthResult::locked($retryAfter) : AuthResult::failed();
    }
}
