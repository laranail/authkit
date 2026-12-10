<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Normalizer;
use RuntimeException;
use SensitiveParameter;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

/**
 * Hashes and checks passwords in Unicode NFKC form when `passwords.normalize_unicode` is on.
 *
 * NFKC rather than NFC: compatibility forms (a full-width letter, a ligature, a superscript digit)
 * are what one keyboard or input method produces where another produces the plain character, and
 * NIST SP 800-63B-4 3.1.1.2 names NFKC or NFKD. NFKC rather than NFKD keeps the stored form short.
 *
 * The extension is detected once, here, by `extension_loaded('intl')` rather than by whether the
 * `Normalizer` class exists: Laravel installs symfony/polyfill-intl-normalizer, which defines the
 * class without the extension, and a password hash must not depend on Unicode tables that move
 * with a Composer update. The option fails loudly without the extension instead of hashing
 * through the polyfill.
 */
final class PasswordNormalizer implements PasswordNormalizerInterface
{
    private bool $intlLoaded;

    /** @param bool|null $intlLoaded null detects the extension; a test passes false to model a host without it */
    public function __construct(
        private Repository $config,
        private Hasher $hasher,
        ?bool $intlLoaded = null,
    ) {
        $this->intlLoaded = $intlLoaded ?? extension_loaded('intl');
    }

    public function enabled(): bool
    {
        return (bool) $this->config->get('laranail.authkit.passwords.normalize_unicode', false);
    }

    public function normalize(#[SensitiveParameter] string $password): string
    {
        if (! $this->enabled()) {
            return $password;
        }

        if (! $this->intlLoaded) {
            throw new RuntimeException(
                'laranail.authkit.passwords.normalize_unicode is on, but the intl extension is not loaded. '
                . 'Install ext-intl, or set AUTHKIT_PASSWORD_NORMALIZE_UNICODE=false: without it no password can be hashed or checked.',
            );
        }

        // False only for bytes that are not valid UTF-8, which have no normal form: they are hashed
        // as received, exactly as they were before the option existed.
        $normalized = Normalizer::normalize($password, Normalizer::FORM_KC);

        return $normalized === false ? $password : $normalized;
    }

    public function matchingForm(#[SensitiveParameter] string $password, ?string $hash): ?string
    {
        if ($hash === null || $hash === '') {
            return null;
        }

        foreach ($this->candidates($password) as $form) {
            if ($this->hasher->check($form, $hash)) {
                return $form;
            }
        }

        return null;
    }

    public function acceptedForm(UserProvider $provider, Authenticatable $user, #[SensitiveParameter] array $credentials): ?string
    {
        foreach ($this->candidates((string) ($credentials['password'] ?? '')) as $form) {
            if ($provider->validateCredentials($user, array_replace($credentials, ['password' => $form]))) {
                return $form;
            }
        }

        return null;
    }

    public function signInForm(UserProvider $provider, Authenticatable $user, #[SensitiveParameter] array $credentials): ?string
    {
        $form = $this->acceptedForm($provider, $user, $credentials);
        $normalized = $this->normalize((string) ($credentials['password'] ?? ''));

        if ($form === null || $form === $normalized) {
            return $form;
        }

        // Only the password as received matched: the hash predates the option. The provider writes
        // the new hash, so it lands in the column and the hasher the application configured.
        $provider->rehashPasswordIfRequired($user, array_replace($credentials, ['password' => $normalized]), force: true);

        // Read back rather than assumed: a custom provider may implement the rehash as a no-op, and
        // answering with the normalised form then would refuse a password that is right.
        $fresh = $provider->retrieveById($user->getAuthIdentifier());

        return $fresh !== null && $provider->validateCredentials($fresh, array_replace($credentials, ['password' => $normalized]))
            ? $normalized
            : $form;
    }

    /**
     * The forms to try, in order: the normalised form, then the password as received when that
     * differs. One form when the option is off, or when normalising changes nothing.
     *
     * @return non-empty-list<string>
     */
    private function candidates(#[SensitiveParameter] string $password): array
    {
        $normalized = $this->normalize($password);

        return $normalized === $password ? [$password] : [$normalized, $password];
    }
}
