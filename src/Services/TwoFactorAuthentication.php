<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use NoDiscard;
use Throwable;
use BackedEnum;
use LogicException;
use Laravel\Fortify\RecoveryCode;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Encryption\Encrypter;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Support\SingleUseLock;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Simtabi\Laranail\AuthKit\Events\RecoveryCodeUsed;
use Simtabi\Laranail\AuthKit\Events\TwoFactorEnabled;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Events\TwoFactorDisabled;
use Simtabi\Laranail\AuthKit\Actions\SendTwoFactorCode;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Events\RecoveryCodesRegenerated;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;
use Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;

final class TwoFactorAuthentication implements TwoFactorAuthenticationInterface
{
    /** `RecoveryCode::generate()` emits 21 characters; asserted, not assumed, in RecoveryCodeTest. */
    private const int RECOVERY_CODE_LENGTH = 21;

    /**
     * This service needs both encryption contracts, and only one of them is bound.
     *
     * `decrypt()` is `Encrypter`'s; `encryptString()` and `decryptString()` are `StringEncrypter`'s.
     * Laravel's own encrypter implements both, which is why typing this as `Encrypter` alone worked
     * while being wrong: any binding that was not also a `StringEncrypter` failed at the first
     * enrolment with "call to undefined method", at the point a secret was being stored.
     *
     * The container cannot autowire an intersection type, and `EncryptionServiceProvider` binds no
     * `StringEncrypter`, so the parameter takes the contract that *is* bound and the check happens
     * here -- once, at construction, with a message naming what is missing, rather than as a
     * PHP error deep in an enrolment.
     */
    private readonly \Illuminate\Contracts\Encryption\Encrypter&StringEncrypter $encrypter;

    public function __construct(
        private TwoFactorAuthenticationProvider $provider,
        private OneTimeCodesInterface $codes,
        private OneTimeCodeIdentity $identity,
        private SendTwoFactorCode $codeSender,
        private Repository $config,
        private \Illuminate\Contracts\Cache\Repository $cache,
        private SingleUseLock $singleUseLock,
        private AccountLockoutInterface $lockout,
        Encrypter $encrypter,
        private Dispatcher $events,
    ) {
        if (! $encrypter instanceof StringEncrypter) {
            throw new LogicException(sprintf(
                'laranail/authkit needs an encrypter implementing %s to store two-factor secrets; '
                . '[%s] does not. Laravel\'s own encrypter does.',
                StringEncrypter::class,
                $encrypter::class,
            ));
        }

        $this->encrypter = $encrypter;
    }

    /**
     * Whether this account carries a factor that must be satisfied.
     *
     * It reads no configuration, and that is the point. `two_factor.enabled` gates the enrolment
     * and challenge endpoints; `two_factor.methods.*` gates which methods may be enrolled. Neither
     * may waive a factor the account has already enrolled, because a flag that can is a flag that
     * turns an enrolled second factor off for everyone -- which this method did until the API login
     * stopped consulting it. A registry lookup here ("is a channel still registered?") is the same
     * bug wearing a different mask: if a destination or channel goes away, the account is reachable
     * by recovery code only, which is locked out rather than waved through, and that is correct.
     *
     * A stored value that is not a case returns false, so an unknown or corrupt method fails closed.
     */
    public function enabled(Authenticatable $user): bool
    {
        $confirmed = $this->value($user, 'two_factor_confirmed_at') !== null;

        return match ($this->storedMethod($user)) {
            TwoFactorMethod::TOTP                        => $confirmed && $this->value($user, 'two_factor_secret') !== null,
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $confirmed,
            TwoFactorMethod::NONE, null                  => false,
        };
    }

    /**
     * The method this account has chosen, as a case.
     *
     * Two controllers each unwrapped the raw `two_factor_method` column themselves -- one inline in
     * a JSON payload, one in a private copy -- so the enum-versus-string handling lived twice
     * outside the class that owns the column, and both read a property `Authenticatable` does not
     * declare. A stored value that is not a case reads as NONE, matching `enabled()`: an unknown or
     * corrupt method fails closed.
     */
    public function methodFor(Authenticatable $user): TwoFactorMethod
    {
        return $this->storedMethod($user) ?? TwoFactorMethod::NONE;
    }

    /**
     * The rules a submitted code must satisfy for this account's own method.
     *
     * Derived from the generator rather than written out, so the two cannot drift: a channel code's
     * length is configuration, and hardcoding `size:6` beside a configured length of 8 rejects every
     * code the package issues.
     *
     * @return array<int, string>
     */
    public function codeRulesFor(Authenticatable $user): array
    {
        return match ($this->storedMethod($user)) {
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $this->codes->validationRules(),
            // Six digits, with the space or hyphen an authenticator app shows between the halves.
            default => ['required', 'string', 'min:6', 'max:12', 'regex:/^[\s\-]*(?:\d[\s\-]*){6}$/'],
        };
    }

    /**
     * The rules a proof must satisfy where a recovery code is accepted too: a challenge, a step-up.
     *
     * A bound, not a shape, because the two alternatives have no common form -- six digits or a
     * 21-character recovery code. The bound is computed from both, so a configured channel length
     * outside that range widens it instead of being refused.
     *
     * @return array<int, string>
     */
    public function proofRulesFor(Authenticatable $user): array
    {
        $lengths = [self::RECOVERY_CODE_LENGTH];

        foreach ($this->codeRulesFor($user) as $rule) {
            if (is_string($rule) && preg_match('/^(?:size|min|max):(\d+)$/', $rule, $matches) === 1) {
                $lengths[] = (int) $matches[1];
            }
        }

        return ['required', 'string', 'min:' . min($lengths), 'max:' . max($lengths)];
    }

    /**
     * Start or resume TOTP enrollment. The secret remains inactive until confirm() succeeds.
     *
     * Named for its method because a code sent to an address or a phone enrolls differently: there
     * is no secret to show and nothing to scan. `beginChannel()` joins it when those land.
     *
     * @return array{secret: string, qr_code_url: string}
     */
    public function beginTotp(Authenticatable $user): array
    {
        EmailVerification::assertVerified($user);

        if ($this->enabled($user)) {
            throw new LogicException(__('laranail/authkit::messages.two_factor_already_enabled'));
        }

        $this->assertEnrollable(TwoFactorMethod::TOTP);

        $stored = $this->value($user, 'two_factor_secret');
        $confirmed = $this->value($user, 'two_factor_confirmed_at');

        $secret = $stored === null || $confirmed !== null
            ? null
            : $this->decrypt((string) $stored);

        if ($secret === null) {
            $secret = $this->provider->generateSecretKey(32);
            $this->fill($user, [
                'two_factor_method'         => TwoFactorMethod::NONE->value,
                'two_factor_secret'         => $this->encrypter->encryptString($secret),
                'two_factor_recovery_codes' => null,
                'two_factor_confirmed_at'   => null,
            ]);
        }

        $label = (string) ($this->value($user, 'email') ?? $user->getAuthIdentifier());

        return [
            'secret'      => $secret,
            'qr_code_url' => $this->provider->qrCodeUrl((string) $this->config->get('app.name'), $label, $secret),
        ];
    }

    /** Confirm enrollment and return one-time recovery codes.     *
     * @return array<int, string>|null The fresh recovery codes, or null when the code was refused.
     */
    #[NoDiscard('the recovery codes are returned once, and null means the factor was not confirmed')]
    public function confirm(Authenticatable $user, string $code): ?array
    {
        $codes = $this->withUserLock($user, fn (): ?array => $this->confirmLocked($user, $code));

        if (is_array($codes)) {
            $this->events->dispatch(new TwoFactorEnabled($user::class, (string) $user->getAuthIdentifier()));
        }

        return is_array($codes) ? $codes : null;
    }

    /**
     * Start enrolment with a delivered code, and send the first one.
     *
     * The method is written immediately and `two_factor_confirmed_at` is left null, so `confirm()`
     * knows which method is being enrolled with no fifth column and no cache entry. `enabled()`
     * requires a confirmation, so the factor is inert until the user proves the channel works --
     * exactly what the TOTP path already does with an unconfirmed secret.
     *
     * Sending is last. A delivery failure leaves the method written and unconfirmed, which is inert
     * and retryable; the reverse order would mint and send a code against a method the account is
     * not enrolling.
     *
     * @return array{method: string, destination_hint: string, code_expires_in: int, resend_available_in: int}
     */
    public function beginChannel(Authenticatable $user, TwoFactorMethod $method): array
    {
        EmailVerification::assertVerified($user);

        if ($this->enabled($user)) {
            throw new LogicException(__('laranail/authkit::messages.two_factor_already_enabled'));
        }

        $this->assertEnrollable($method);

        // Before the write, not after: a missing destination or an unregistered channel is a
        // precondition, and a request refused on one must leave no trace. Only a genuine transport
        // failure below leaves the method written and unconfirmed, which is inert and retryable.
        $this->codeSender->assertDeliverable($user, $method, OneTimeCodePurpose::TwoFactorEnrolment);

        $this->fill($user, [
            'two_factor_method'         => $method->value,
            'two_factor_secret'         => null,
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at'   => null,
        ]);

        $hint = $this->codeSender->execute($user, $method, OneTimeCodePurpose::TwoFactorEnrolment);

        return [
            'method'              => $method->value,
            'destination_hint'    => $hint,
            'code_expires_in'     => (int) $this->config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
            'resend_available_in' => (int) $this->config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60),
        ];
    }

    /**
     * Send another code for a step already under way, returning the masked destination.
     *
     * The store replaces the identifier's previous code, so a resend is idempotent by construction
     * and needs no separate invalidation.
     */
    public function sendCode(Authenticatable $user, OneTimeCodePurpose $purpose): string
    {
        $method = TwoFactorMethod::tryFrom((string) $this->value($user, 'two_factor_method'));

        return match ($method) {
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $this->codeSender->execute($user, $method, $purpose),
            default                                      => throw new LogicException(__('laranail/authkit::messages.two_factor_method_sends_no_code')),
        };
    }

    /**
     * @deprecated Use beginTotp(). Kept because `laranail/authkit-preset` and applications call it;
     *             may be removed in the next minor after 0.1.
     *
     * @return array{secret: string, qr_code_url: string}
     */
    public function begin(Authenticatable $user): array
    {
        return $this->beginTotp($user);
    }

    /**
     * Consume a factor at the login challenge: either a TOTP code or a single-use recovery code.
     *
     * Three proofs, three names. The enrolment proof is `confirm()`, which already has its own name
     * and its own body. These two share a body today and will not: a channel challenge consumes a
     * code that was sent when the challenge was issued, while a step-up has to mint and send its
     * own. A boolean parameter switching that is two methods, so they are two methods now, before
     * the behaviour divides.
     */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function verifyChallenge(Authenticatable $user, string $code, ?string $guard = null): bool
    {
        return $this->verifyWithLockout(
            $user,
            $code,
            OneTimeCodePurpose::TwoFactorChallenge,
            $guard ?? (string) $this->config->get('laranail.authkit.guard', 'web'),
        );
    }

    /** Consume a factor to authorize a privileged change: disabling it, or rotating recovery codes. */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function verifyStepUp(Authenticatable $user, string $code): bool
    {
        return $this->verifyWithLockout(
            $user,
            $code,
            OneTimeCodePurpose::TwoFactorStepUp,
            (string) $this->config->get('laranail.authkit.guard', 'web'),
        );
    }

    /**
     * @deprecated Use verifyChallenge() at a login challenge or verifyStepUp() to authorize a
     *             change. Kept because `laranail/authkit-preset` and applications call it; may be
     *             removed in the next minor after 0.1.
     */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function verify(Authenticatable $user, string $code): bool
    {
        return $this->verifyChallenge($user, $code);
    }

    public function disable(Authenticatable $user): void
    {
        $wasEnabled = $this->enabled($user);
        $this->fill($user, [
            'two_factor_method'         => TwoFactorMethod::NONE->value,
            'two_factor_secret'         => null,
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at'   => null,
        ]);

        // Drop every outstanding code for this account, across purposes and both channels.
        // Without this, a code minted moments before a disable is still live after a re-enrol
        // inside its validity window -- a proof issued against a factor that no longer exists.
        foreach (OneTimeCodePurpose::cases() as $purpose) {
            foreach ([TwoFactorMethod::EMAIL, TwoFactorMethod::SMS] as $method) {
                $this->codes->forget($this->identity->for($user, $purpose, $method));
            }
        }

        if ($wasEnabled) {
            $this->events->dispatch(new TwoFactorDisabled($user::class, (string) $user->getAuthIdentifier()));
        }
    }

    /**
     * @return array<int, string>
     */
    public function recoveryCodes(Authenticatable $user): array
    {
        $stored = $this->value($user, 'two_factor_recovery_codes');

        if (! is_string($stored) || $stored === '') {
            return [];
        }

        $plain = $this->decrypt($stored);

        if ($plain === null) {
            return [];
        }

        try {
            $codes = json_decode($plain, true, flags: JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return [];
        }

        return is_array($codes) ? $codes : [];
    }

    /**
     * @return array<int, string>
     */
    public function rotateRecoveryCodes(Authenticatable $user): array
    {
        $codes = array_map(static fn (): string => RecoveryCode::generate(), range(1, 8));
        $this->fill($user, ['two_factor_recovery_codes' => $this->encrypter->encryptString(json_encode($codes, JSON_THROW_ON_ERROR))]);
        $this->events->dispatch(new RecoveryCodesRegenerated($user::class, (string) $user->getAuthIdentifier()));

        return $codes;
    }

    /**
     * The method column as a case, null where it holds something that is not one.
     *
     * Fortify's own enrolment writes a secret and a confirmation time and no method, so a confirmed
     * secret beside an empty method or `none` is an authenticator factor. Reading it as no factor
     * would sign those accounts in on the password alone.
     */
    private function storedMethod(Authenticatable $user): ?TwoFactorMethod
    {
        $stored = (string) $this->value($user, 'two_factor_method');

        if (($stored === '' || $stored === TwoFactorMethod::NONE->value)
            && $this->value($user, 'two_factor_confirmed_at') !== null
            && $this->value($user, 'two_factor_secret') !== null) {
            return TwoFactorMethod::TOTP;
        }

        return TwoFactorMethod::tryFrom($stored);
    }

    /**
     * The shared proof seam: refuses a locked account, records a failed proof against the account's
     * lockout counter, and clears partial failures on success.
     *
     * Recording lives here rather than only in the API controller so every caller -- including the
     * browser preset's challenge controller -- gets the same accounting. It runs inside the user
     * lock and only after a proof was actually attempted, so contention that times the lock out is
     * not counted as a wrong code.
     */
    private function verifyWithLockout(
        Authenticatable $user,
        string $code,
        OneTimeCodePurpose $purpose,
        string $guard,
    ): bool {
        if (! $this->enabled($user)) {
            return false;
        }

        $this->lockout->assertUnlocked($user, $guard);

        $verified = $this->withUserLock($user, function () use ($user, $code, $purpose, $guard): bool {
            $valid = $this->verifyLocked($user, $code, $purpose);

            if ($valid) {
                $this->lockout->recordSuccess($user, $guard);
            } else {
                $this->lockout->recordFailure($user, $guard);
            }

            return $valid;
        });

        return $verified === true;
    }

    /**
     * The one place `two_factor.methods.*` is read.
     *
     * It gates enrolment and nothing else. `enabled()` must never consult it: a flag that can waive
     * a factor an account has already enrolled turns the second factor off for everyone, and
     * switching a method off is meant to stop new enrolments, not to strand existing ones.
     */
    private function assertEnrollable(TwoFactorMethod $method): void
    {
        $default = $method === TwoFactorMethod::TOTP;

        if (! (bool) $this->config->get('laranail.authkit.two_factor.methods.' . $method->value, $default)) {
            throw new LogicException(__('laranail/authkit::messages.two_factor_method_unavailable'));
        }
    }

    /**
     * @return array<int, string>|null
     */
    private function confirmLocked(Authenticatable $user, string $code): ?array
    {
        if ($this->value($user, 'two_factor_confirmed_at') !== null) {
            return null;
        }

        $method = TwoFactorMethod::tryFrom((string) $this->value($user, 'two_factor_method'));

        if (! $this->proveEnrolment($user, $method, $code)) {
            return null;
        }

        // The method being enrolled is kept, not overwritten: `beginChannel()` wrote it, while
        // `beginTotp()` leaves NONE until a secret is proved, so only that case becomes TOTP.
        $enrolled = match ($method) {
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $method,
            default                                      => TwoFactorMethod::TOTP,
        };

        $codes = array_map(static fn (): string => RecoveryCode::generate(), range(1, 8));
        $this->fill($user, [
            'two_factor_method'         => $enrolled->value,
            'two_factor_recovery_codes' => $this->encrypter->encryptString(json_encode($codes, JSON_THROW_ON_ERROR)),
            'two_factor_confirmed_at'   => now(),
        ]);

        return $codes;
    }

    private function verifyLocked(Authenticatable $user, string $code, OneTimeCodePurpose $purpose): bool
    {
        if (! $this->enabled($user)) {
            return false;
        }

        $codes = $this->recoveryCodes($user);
        $normalized = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $code) ?? '');
        $index = array_search($normalized, array_map(
            static fn (string $stored): string => strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $stored) ?? ''),
            $codes,
        ), true);

        if ($index !== false) {
            unset($codes[$index]);
            $this->fill($user, [
                'two_factor_recovery_codes' => $codes === []
                    ? null
                    : $this->encrypter->encryptString(json_encode(array_values($codes), JSON_THROW_ON_ERROR)),
            ]);
            $this->events->dispatch(new RecoveryCodeUsed($user::class, (string) $user->getAuthIdentifier(), count($codes)));

            return true;
        }

        $method = TwoFactorMethod::tryFrom((string) $this->value($user, 'two_factor_method'));

        return match ($method) {
            // The purpose is the caller's, which is why this is not one method with a flag: a code
            // sent for a login challenge must not authorize disabling the factor it satisfied.
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $this->codes->validate(
                $this->identity->for($user, $purpose, $method),
                $code,
            ),
            default => $this->verifyTotp($user, $code),
        };
    }

    /**
     * The proof that an enrolment is genuine, which differs per method.
     *
     * TOTP proves the user holds the secret the server just generated; a channel proves the
     * destination receives what the server sent. The enrolment purpose is its own, so an enrolment
     * code cannot be replayed to complete a login.
     */
    private function proveEnrolment(Authenticatable $user, ?TwoFactorMethod $method, string $code): bool
    {
        return match ($method) {
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $this->codes->validate(
                $this->identity->for($user, OneTimeCodePurpose::TwoFactorEnrolment, $method),
                $code,
            ),
            TwoFactorMethod::TOTP, TwoFactorMethod::NONE => $this->value($user, 'two_factor_secret') !== null
                && $this->verifyTotp($user, $code),
            null => false,
        };
    }

    private function verifyTotp(Authenticatable $user, string $code): bool
    {
        $secret = $this->decrypt((string) $this->value($user, 'two_factor_secret'));

        if ($secret === null) {
            return false;
        }

        // Authenticator apps show "123 456"; the separator is not part of the code.
        $code = preg_replace('/[\s\-]+/', '', $code) ?? $code;

        if (! $this->provider->verify($secret, $code)) {
            return false;
        }

        return $this->claimCode($secret, $code);
    }

    /**
     * Records that this code was used, and refuses it when it already was.
     *
     * Fortify's provider keeps the newest accepted step in the cache, but wraps that read and that
     * write in `rescue()`: when the cache fails it verifies without recording anything, so a code
     * stays replayable for the rest of its window. This is a second, independent record, written with
     * the atomic `add()` and with no `rescue()`, so a failure here is an exception on the challenge
     * (unavailable) and never a verification that quietly skipped its replay check. It lives as long
     * as the provider's window, which is the longest a code can still verify.
     */
    private function claimCode(string $secret, string $code): bool
    {
        $window = $this->config->get('fortify-options.two-factor-authentication.window');
        $window = is_int($window) ? $window : 1;

        return $this->cache->add(
            'authkit:two-factor:used:' . hash_hmac('sha256', $secret . '|' . $code, (string) $this->config->get('app.key')),
            true,
            ($window * 2 + 1) * 30,
        );
    }

    /**
     * Null when the stored payload cannot be read, which in practice means a rotated or
     * mismatched APP_KEY. Every caller then fails closed, the way `recoveryCodes()` already
     * returns an empty list, instead of a DecryptException escaping as a 500 from the challenge.
     */
    private function decrypt(string $secret): ?string
    {
        try {
            $plain = $this->encrypter->decryptString($secret);

            // Fortify's own actions write with encrypt(), which serialises the string first, and
            // decryptString() hands that serialised text back untouched: `s:32:"...";`.
            if (preg_match('/^s:\d+:"/', $plain) === 1) {
                $unserialized = @unserialize($plain, ['allowed_classes' => false]);

                return is_string($unserialized) ? $unserialized : null;
            }

            return $plain;
        } catch (Throwable) {
            // Back-compat: secrets written with encrypt() rather than encryptString().
            try {
                return (string) $this->encrypter->decrypt($secret);
            } catch (Throwable) {
                return null;
            }
        }
    }

    private function value(Authenticatable $user, string $key): mixed
    {
        $value = method_exists($user, 'getAttribute') ? $user->getAttribute($key) : null;

        return $value instanceof BackedEnum ? $value->value : $value;
    }

    /**
     * @param array<string, mixed> $attributes
     */
    private function fill(Authenticatable $user, array $attributes): void
    {
        if (method_exists($user, 'forceFill')) {
            $user->forceFill($attributes)->save();
        }
    }

    private function withUserLock(Authenticatable $user, callable $callback): mixed
    {
        $lockKey = 'authkit:two-factor:verify:' . hash(
            'sha256',
            $user::class . ':' . (string) $user->getAuthIdentifier(),
        );

        // Three of the stores Laravel ships are not LockProviders -- apc, session and storage.
        // `SingleUseLock` fails closed for them by default rather than running this read/verify/
        // write sequence unlocked, where two concurrent requests could both spend one recovery code
        // or challenge. The failure names the store and the `single_use.require_lock` opt-out.
        $store = $this->singleUseLock->providerFor($this->cache);

        if ($store === null) {
            return $callback();
        }

        try {
            return $store->lock($lockKey, 10)->block(5, $callback);
        } catch (LockTimeoutException) {
            return false;
        }
    }
}
