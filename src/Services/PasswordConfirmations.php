<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use SensitiveParameter;
use Illuminate\Http\Request;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Support\CurrentGuard;
use Illuminate\Contracts\Cache\Repository as Cache;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Support\EmailCodeConfirmation;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodeDeliveryFailure;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Support\PasswordConfirmationStamp;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordConfirmationsInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;

final class PasswordConfirmations implements PasswordConfirmationsInterface
{
    /** Laravel's own key, so a browser confirmation here and one through `password.confirm` agree. */
    private const string SESSION_KEY = 'auth.password_confirmed_at';

    public function __construct(
        private Cache $cache,
        private Repository $config,
        private Hasher $hasher,
        private AccountLockoutInterface $lockout,
        private PasswordNormalizerInterface $passwords,
        private OneTimeCodesInterface $codes,
        private OneTimeCodeIdentity $identity,
        private OneTimeCodeLimitsInterface $limits,
        private TwoFactorAuthenticationInterface $twoFactor,
        private PasswordConfirmationStamp $stamp,
        private CurrentGuard $currentGuard,
        private EmailCodeConfirmation $emailCodes,
    ) {}

    public function confirm(Request $request, Authenticatable $user, #[SensitiveParameter] string $password): int
    {
        $this->check($user, $password);

        return $this->record($request);
    }

    public function confirmWithCode(Request $request, Authenticatable $user, #[SensitiveParameter] string $code): int
    {
        $this->checkCode($user, $code);

        return $this->record($request);
    }

    public function checkCode(Authenticatable $user, #[SensitiveParameter] string $code): void
    {
        // Refused here too, not only at sending: a code minted before the account chose a password,
        // or before the restriction applied, must not work.
        if (! $this->emailCodes->allowedFor($user)) {
            throw ValidationException::withMessages(['code' => OneTimeCodeDeliveryFailure::NotAllowed->message()]);
        }

        $this->limits->assertCanVerify($user);

        $identifier = $this->identity->for($user, OneTimeCodePurpose::PasswordConfirmation, TwoFactorMethod::EMAIL);

        if (! $this->codes->validate($identifier, $code)) {
            $this->limits->recordVerifyFailure($user);

            throw ValidationException::withMessages(['code' => __('laranail/authkit::messages.invalid_verification_code')]);
        }

        $this->limits->clearVerifyFailures($user);
    }

    public function check(Authenticatable $user, #[SensitiveParameter] string $password): void
    {
        $guard = $this->currentGuard->sessionGuardFor($user)
            ?? (string) $this->config->get('laranail.authkit.guard', 'web');

        // Refused before the hash is checked: a lock lasts until the password is reset, and a
        // right password must not be learnable from an account that is locked.
        $this->lockout->assertUnlocked($user, $guard);

        // With Unicode normalisation off, the check is the hasher's, exactly as before it existed.
        $matches = $this->passwords->enabled()
            ? $this->passwords->matchingForm($password, $user->getAuthPassword()) !== null
            : $this->hasher->check($password, $user->getAuthPassword());

        if (! $matches) {
            // Counted like a failed sign-in. A stolen token must not become an unlimited way to
            // guess the password behind it, which is the proof this endpoint exists to ask for.
            $retryAfter = $this->lockout->recordFailure($user, $guard);

            if ($retryAfter > 0) {
                throw $this->lockout->lockedException($retryAfter);
            }

            throw ValidationException::withMessages(['password' => __('laranail/authkit::messages.incorrect_password')]);
        }

        // As at sign-in: only the second factor clears the count of an account that has one.
        if (! $this->twoFactor->enabled($user)) {
            $this->lockout->recordSuccess($user, $guard);
        }
    }

    public function isFresh(Request $request): bool
    {
        $confirmedAt = $this->confirmedAt($request);

        return $confirmedAt !== null && now()->getTimestamp() - $confirmedAt < $this->timeoutSeconds();
    }

    public function confirmedAt(Request $request): ?int
    {
        $key = $this->tokenKey($request);

        if ($key !== null) {
            $value = $this->cache->get($key);

            return is_int($value) ? $value : null;
        }

        if ($request->hasSession()) {
            if (! $this->stamp->counts($request->session())) {
                return null;
            }

            $value = $request->session()->get(self::SESSION_KEY);

            return is_numeric($value) ? (int) $value : null;
        }

        return null;
    }

    public function timeoutSeconds(): int
    {
        return max(1, (int) $this->config->get('laranail.authkit.password_confirmation.timeout_seconds', 10800));
    }

    /** Record a fresh confirmation for this credential: against a token, or in the session. */
    private function record(Request $request): int
    {
        $now = now()->getTimestamp();
        $key = $this->tokenKey($request);

        if ($key !== null) {
            $this->cache->put($key, $now, $this->timeoutSeconds());
        } elseif ($request->hasSession()) {
            $request->session()->put(self::SESSION_KEY, $now);
        }

        return $now;
    }

    /**
     * The cache key for the token behind this request, or null when it was not authenticated by a
     * stored token -- a browser session, or Sanctum's cookie-based `TransientToken`.
     */
    private function tokenKey(Request $request): ?string
    {
        $user = $request->user();
        $token = $user !== null && method_exists($user, 'currentAccessToken') ? $user->currentAccessToken() : null;

        // Sanctum's token is a model; Passport's is not, and names its row in `oauth_access_token_id`.
        $id = $token instanceof Model ? $token->getKey() : (is_object($token) ? $token->oauth_access_token_id ?? null : null);

        if (! is_scalar($id)) {
            return null;
        }

        return 'laranail-authkit:password-confirmed:' . hash('sha256', $token::class . '|' . $id);
    }
}
