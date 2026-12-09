<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Throwable;
use BackedEnum;
use LogicException;
use Laravel\Fortify\RecoveryCode;
use Illuminate\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;

final class TwoFactorAuthentication
{
    /** `RecoveryCode::generate()` emits 21 characters; asserted, not assumed, in RecoveryCodeTest. */
    private const int RECOVERY_CODE_LENGTH = 21;

    public function __construct(
        private TwoFactorAuthenticationProvider $provider,
        private OneTimeCodes $codes,
        private OneTimeCodeIdentity $identity,
        private \Illuminate\Contracts\Config\Repository $config,
        private \Illuminate\Contracts\Cache\Repository $cache,
        private \Illuminate\Contracts\Encryption\Encrypter $encrypter,
        private \Illuminate\Contracts\Events\Dispatcher $events,
    ) {}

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

        return match (TwoFactorMethod::tryFrom((string) $this->value($user, 'two_factor_method'))) {
            TwoFactorMethod::TOTP                        => $confirmed && $this->value($user, 'two_factor_secret') !== null,
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $confirmed,
            TwoFactorMethod::NONE, null                  => false,
        };
    }

    /**
     * The rules a submitted code must satisfy for this account's own method.
     *
     * Derived from the generator rather than written out, so the two cannot drift: a channel code's
     * length is configuration, and hardcoding `size:6` beside a configured length of 8 rejects every
     * code the package issues.
     */
    public function codeRulesFor(Authenticatable $user): array
    {
        return match (TwoFactorMethod::tryFrom((string) $this->value($user, 'two_factor_method'))) {
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => $this->codes->validationRules(),
            default                                      => ['required', 'string', 'size:6', 'regex:/^\d{6}$/'],
        };
    }

    /**
     * The rules a proof must satisfy where a recovery code is accepted too: a challenge, a step-up.
     *
     * A bound, not a shape, because the two alternatives have no common form -- six digits or a
     * 21-character recovery code. The bound is computed from both, so a configured channel length
     * outside that range widens it instead of being refused.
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
     */
    public function beginTotp(Authenticatable $user): array
    {
        if ($this->enabled($user)) {
            throw new LogicException(__('laranail/authkit::messages.two_factor_already_enabled'));
        }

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

    /** Confirm enrollment and return one-time recovery codes. */
    public function confirm(Authenticatable $user, string $code): ?array
    {
        $codes = $this->withUserLock($user, fn (): ?array => $this->confirmLocked($user, $code));

        if (is_array($codes)) {
            $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\TwoFactorEnabled($user::class, (string) $user->getAuthIdentifier()));
        }

        return is_array($codes) ? $codes : null;
    }

    /**
     * @deprecated Use beginTotp(). Kept because `laranail/authkit-preset` and applications call it;
     *             may be removed in the next minor after 0.1.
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
    public function verifyChallenge(Authenticatable $user, string $code): bool
    {
        return $this->withUserLock($user, fn (): bool => $this->verifyLocked($user, $code));
    }

    /** Consume a factor to authorize a privileged change: disabling it, or rotating recovery codes. */
    public function verifyStepUp(Authenticatable $user, string $code): bool
    {
        return $this->withUserLock($user, fn (): bool => $this->verifyLocked($user, $code));
    }

    /**
     * @deprecated Use verifyChallenge() at a login challenge or verifyStepUp() to authorize a
     *             change. Kept because `laranail/authkit-preset` and applications call it; may be
     *             removed in the next minor after 0.1.
     */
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
            $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\TwoFactorDisabled($user::class, (string) $user->getAuthIdentifier()));
        }
    }

    public function recoveryCodes(Authenticatable $user): array
    {
        $stored = $this->value($user, 'two_factor_recovery_codes');

        if (! is_string($stored) || $stored === '') {
            return [];
        }

        try {
            $codes = json_decode($this->encrypter->decryptString($stored), true, flags: JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return [];
        }

        return is_array($codes) ? $codes : [];
    }

    public function rotateRecoveryCodes(Authenticatable $user): array
    {
        $codes = array_map(static fn (): string => RecoveryCode::generate(), range(1, 8));
        $this->fill($user, ['two_factor_recovery_codes' => $this->encrypter->encryptString(json_encode($codes, JSON_THROW_ON_ERROR))]);
        $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\RecoveryCodesRegenerated($user::class, (string) $user->getAuthIdentifier()));

        return $codes;
    }

    private function confirmLocked(Authenticatable $user, string $code): ?array
    {
        $stored = $this->value($user, 'two_factor_secret');

        if ($stored === null || $this->value($user, 'two_factor_confirmed_at') !== null) {
            return null;
        }

        $secret = $this->decrypt((string) $stored);

        if ($secret === null || ! $this->provider->verify($secret, $code)) {
            return null;
        }

        $codes = array_map(static fn (): string => RecoveryCode::generate(), range(1, 8));
        $this->fill($user, [
            'two_factor_method'         => TwoFactorMethod::TOTP->value,
            'two_factor_recovery_codes' => $this->encrypter->encryptString(json_encode($codes, JSON_THROW_ON_ERROR)),
            'two_factor_confirmed_at'   => now(),
        ]);

        return $codes;
    }

    private function verifyLocked(Authenticatable $user, string $code): bool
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

            return true;
        }

        return match (TwoFactorMethod::tryFrom((string) $this->value($user, 'two_factor_method'))) {
            // Unreachable today: nothing enrols a channel until the delivery contract lands, and
            // `enabled()` already refused anything unconfirmed. Stated rather than left to a failed
            // decrypt of a null secret, which is what this would otherwise do.
            TwoFactorMethod::EMAIL, TwoFactorMethod::SMS => false,
            default                                      => $this->verifyTotp($user, $code),
        };
    }

    private function verifyTotp(Authenticatable $user, string $code): bool
    {
        $secret = $this->decrypt((string) $this->value($user, 'two_factor_secret'));

        return $secret !== null && $this->provider->verify($secret, $code);
    }

    /**
     * Null when the stored payload cannot be read, which in practice means a rotated or
     * mismatched APP_KEY. Every caller then fails closed, the way `recoveryCodes()` already
     * returns an empty list, instead of a DecryptException escaping as a 500 from the challenge.
     */
    private function decrypt(string $secret): ?string
    {
        try {
            return $this->encrypter->decryptString($secret);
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

        $store = $this->cache->getStore();

        // Three of the stores Laravel ships are not LockProviders -- apc, session and storage --
        // and $this->cache->lock() on one of them fails with PHP's Error: Call to undefined method,
        // surfacing as a 500 on the challenge. Not BadMethodCallException, as this comment said
        // until it was checked: none of those stores declares lock() or __call, and
        // Repository::__call forwards straight to the store, so nothing translates the call into
        // an exception type. IdentityLinking::spend() already degrades exactly this way.
        if (! $store instanceof LockProvider) {
            return $callback();
        }

        try {
            return $store->lock($lockKey, 10)->block(5, $callback);
        } catch (LockTimeoutException) {
            return false;
        }
    }
}
