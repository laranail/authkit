<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use NoDiscard;
use InvalidArgumentException;
use Illuminate\Validation\Rules\Password;
use Simtabi\Laranail\AuthKit\Rules\NotCommonPassword;
use Simtabi\Laranail\AuthKit\Rules\PasswordFitsHasher;

/**
 * The NIST SP 800-63B-4 password profile, as validation rules.
 *
 * Section 3.1.1.2 sets the shape: at least 15 characters for a password that is the only factor,
 * at least 8 when it is always one of two; at least 64 accepted; no composition rules (no "must
 * contain a digit"); and a blocklist. Composition rules are left out on purpose -- NIST found they
 * push people to predictable substitutions without adding strength.
 *
 * Built only through valid lengths, so a configuration that would fall below NIST's floor cannot
 * produce rules at all: it throws when the first password is validated, naming the setting.
 */
final readonly class PasswordPolicy
{
    public const int SINGLE_FACTOR_MINIMUM = 15;

    public const int MULTI_FACTOR_MINIMUM = 8;

    public const int ACCEPTED_LENGTH = 64;

    public function __construct(
        public int $minLength,
        public int $maxLength,
        public bool $checkBreached,
    ) {
        if ($minLength < self::MULTI_FACTOR_MINIMUM) {
            throw new InvalidArgumentException(sprintf(
                'laranail.authkit.passwords minimum length must be at least %d (NIST SP 800-63B-4), got %d.',
                self::MULTI_FACTOR_MINIMUM,
                $minLength,
            ));
        }

        if ($maxLength < max($minLength, self::ACCEPTED_LENGTH)) {
            throw new InvalidArgumentException(sprintf(
                'laranail.authkit.passwords.max_length must accept at least %d characters and the minimum, got %d.',
                self::ACCEPTED_LENGTH,
                $maxLength,
            ));
        }
    }

    /**
     * @param list<string> $contextFields submitted fields a password must not contain
     *
     * @return list<mixed>
     */
    #[NoDiscard]
    public function rules(string $serviceName, array $contextFields, string $hashDriver): array
    {
        $length = Password::min($this->minLength)->max($this->maxLength);

        return [
            // Laravel's check sends five characters of the password's SHA-1 to Have I Been Pwned's
            // range API, with padding, and treats an unreachable service as "not found" -- so an
            // outage never blocks a sign-up, and the bundled list below still applies.
            $this->checkBreached ? $length->uncompromised() : $length,
            new NotCommonPassword($serviceName, $contextFields),
            new PasswordFitsHasher($hashDriver),
        ];
    }
}
