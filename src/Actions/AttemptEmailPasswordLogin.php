<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use NoDiscard;
use SensitiveParameter;
use Illuminate\Http\Request;
use Illuminate\Cache\RateLimiter;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\AuthStatus;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Simtabi\Laranail\AuthKit\Events\AuthenticationFailed;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;
use Simtabi\Laranail\AuthKit\Contracts\AttemptEmailPasswordLoginInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

class AttemptEmailPasswordLogin implements AttemptEmailPasswordLoginInterface
{
    public function __construct(
        private AuthFactory $auth,
        private RateLimiter $limiter,
        private AccountLockoutInterface $lockout,
        private Repository $config,
        private Dispatcher $events,
        private LoginRiskAssessorInterface $risk,
        private PasswordNormalizerInterface $passwords,
        private PasswordChangeRequirementsInterface $passwordChanges,
        private TwoFactorAuthenticationInterface $twoFactor,
        private Hasher $hasher,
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
            $this->events->dispatch(new AuthenticationFailed($guard, 'throttled'));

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

        // An unconfirmed result clears the limiter as a passed one does, and never hits it: the
        // password was correct, so counting it would lock an account out of the one thing it can
        // still do -- read its email and come back -- and an attacker who already has the password
        // gains nothing from the attempt either way.
        if ($result->isPassed() || $result->status === AuthStatus::Unconfirmed) {
            $this->limiter->clear(key: $key);
        } else {
            $this->limiter->hit(key: $key, decaySeconds: $decaySeconds);
        }

        if (! $result->isPassed()) {
            $this->events->dispatch(new AuthenticationFailed(
                $guard,
                match ($result->status) {
                    AuthStatus::Locked      => 'locked',
                    AuthStatus::Unconfirmed => 'email_unconfirmed',
                    default                 => 'invalid_credentials',
                },
            ));
        }

        return $result;
    }

    /**
     * Refuse a sign-in whose address is still unproven, or null to let it through.
     *
     * Off by default (`login.require_verified_email`), so nothing changes for an application that
     * does not ask for this. On, it needs the user model to implement `MustVerifyEmail`, which is
     * what `Support\EmailVerification` reads and what the framework's own `verified` middleware
     * reads: a model without the contract has no unproven addresses, so the gate cannot refuse
     * anybody and `docs/login.md` says so.
     *
     * The refusal sends the verification mail itself, within a cooldown. The alternative was a 403
     * naming the resend endpoint, and that endpoint is behind `AuthKit::apiTokenMiddleware()` --
     * a client refused a sign-in holds no token, so it could never reach it. Rather than mint a
     * token for an account that has not proved its address, the attempt that is refused is the
     * resend.
     */
    private function unconfirmed(Authenticatable $user): ?AuthResult
    {
        if (! (bool) $this->config->get('laranail.authkit.login.require_verified_email', false)) {
            return null;
        }

        // The class that declares `sendEmailVerificationNotification()`, which may not be `$user`'s.
        $subject = EmailVerification::subject($user);

        if ($subject === null || $subject->hasVerifiedEmail()) {
            return null;
        }

        $cooldown = max(0, (int) $this->config->get(
            'laranail.authkit.login.verification_resend_cooldown_seconds',
            120,
        ));

        // Keyed on the account, not on the address or the IP: the mailbox is what is being spared,
        // and an account reachable from several addresses is still one mailbox per account here.
        $key = 'authkit:verification-resend:' . $user::class . '|' . $user->getAuthIdentifier();

        if ($cooldown > 0 && $this->limiter->tooManyAttempts(key: $key, maxAttempts: 1)) {
            return AuthResult::unconfirmed($user, resendAvailableInSeconds: $this->limiter->availableIn(key: $key));
        }

        if ($cooldown > 0) {
            $this->limiter->hit(key: $key, decaySeconds: $cooldown);
        }

        $subject->sendEmailVerificationNotification();

        return AuthResult::unconfirmed($user, verificationSent: true, resendAvailableInSeconds: $cooldown > 0 ? $cooldown : null);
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
     *
     * An identifier that resolves no account is counted under a decoy lockout keyed on a digest
     * of the submitted identifier and guard, with the same threshold, duration and storage as a
     * real account. Without it, the threshold attempt would answer `locked`/429 for a known
     * account and `failed`/422 for an unknown one, an account-enumeration oracle. No risk record
     * or account event is written for a decoy: there is no account.
     */
    private function retrieve(UserProvider $provider, string $identifier, #[SensitiveParameter] string $password, string $guard, ?string $ip, ?string $userAgent): AuthResult
    {
        $candidates = [];
        $retryAfter = 0;
        $hashed = false;
        foreach (AuthKit::loginIdentifiers() as $column) {
            [$user, $credentials] = $this->find($provider, $column, $identifier, $password);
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
            $hashed = $hashed || (string) $user->getAuthPassword() !== '';
            // With `passwords.normalize_unicode` off this is `validateCredentials()` and nothing
            // more; with it on, a hash of the password as typed is moved onto the normalised form.
            if ($this->passwords->signInForm($provider, $user, $credentials) !== null) {
                // With a second factor still to come, the password alone clears nothing: a new
                // sign-in would otherwise reset the count of wrong codes before each batch.
                $remaining = $this->twoFactor->enabled($user)
                    ? $this->lockout->retryAfter($user, $guard)
                    : $this->lockout->recordSuccess($user, $guard);
                if ($remaining === 0) {
                    $this->passwordChanges->flagIfBreached($user, $password);

                    // After the lockout counter is cleared and the breach flag is written: the
                    // password was right, so everything a correct password earns has happened. The
                    // only thing withheld is the sign-in itself.
                    return $this->unconfirmed($user) ?? AuthResult::passed($user);
                }
                $retryAfter = max($retryAfter, $remaining);
            }
        }

        if ($candidates === []) {
            $remaining = $this->lockout->retryAfterUnknownIdentifier($identifier, $guard);
            if ($remaining > 0) {
                return AuthResult::locked($remaining);
            }

            $this->spendOneHash($password);

            $retryAfter = $this->lockout->recordUnknownIdentifierFailure($identifier, $guard);

            return $retryAfter > 0 ? AuthResult::locked($retryAfter) : AuthResult::failed();
        }

        if ($retryAfter > 0) {
            return AuthResult::locked($retryAfter);
        }
        // An account with no password had nothing to check against.
        if (! $hashed) {
            $this->spendOneHash($password);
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

    /**
     * One column's account for the identifier, with the credentials that found it.
     *
     * A lock follows an account, and an unregistered identifier's decoy lock follows the identifier
     * lowercased and trimmed. Both sides have to agree on which spellings are the same one, or
     * locking `ama@…` and then trying `AMA@…` tells whether there is an account. So a spelling in
     * another case is looked up lowercased, as addresses and usernames are stored, and a row the
     * database matched only through its collation (an accent, a width) is not that account.
     *
     * @return array{?Authenticatable, array<string, string>}
     */
    private function find(UserProvider $provider, string $column, string $identifier, #[SensitiveParameter] string $password): array
    {
        foreach (array_unique([$identifier, mb_strtolower($identifier)]) as $spelling) {
            $credentials = [$column => $spelling, 'password' => $password];
            $user = $provider->retrieveByCredentials($credentials);

            if ($user !== null && $this->spelledAs($provider, $user, $column, $identifier)) {
                return [$user, $credentials];
            }
        }

        return [null, []];
    }

    private function spelledAs(UserProvider $provider, Authenticatable $user, string $column, string $identifier): bool
    {
        // Only Laravel's own Eloquent lookup is a plain `where`. A provider of the application's own
        // may match a column in a way of its own, such as a formatted phone number.
        if ($provider::class !== EloquentUserProvider::class || ! $user instanceof Model) {
            return true;
        }

        $stored = $user->getRawOriginal($column);

        return ! is_string($stored) || mb_strtolower(trim($stored)) === mb_strtolower(trim($identifier));
    }

    /**
     * Do the work of one password check where there is no hash to check against, so the time an
     * answer takes does not say whether the address has an account.
     */
    private function spendOneHash(#[SensitiveParameter] string $password): void
    {
        $this->hasher->make($password);
    }
}
