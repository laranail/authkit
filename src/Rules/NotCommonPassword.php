<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Rules;

use Closure;
use RuntimeException;
use Illuminate\Contracts\Validation\DataAwareRule;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * Refuses a password that is common, repetitive, or built from the account's own details.
 *
 * NIST SP 800-63B-4 section 3.1.1.2 requires checking a new password against a blocklist of
 * commonly used, expected or compromised values, and names the service's name and the username
 * among the expected ones. Three checks, cheapest first, all case-insensitive:
 *
 * - the bundled list, `resources/passwords/common.txt`: the 11,611 entries of 8 or more characters
 *   from zxcvbn's list of 30,000 common passwords, licensed MIT, in `resources/passwords/LICENSE`;
 * - repetition: a password made of one unit repeated -- `aaaaaaaaaaaaaaa`, `abcdabcdabcdabcd`,
 *   `passwordpassword` -- where the unit is four characters or fewer, or is itself on the list;
 * - context: the service's name, and each word of four or more characters in the submitted
 *   email's local part, name and login identifiers.
 *
 * A breached-password check is a separate rule (Laravel's `uncompromised()`), because it needs
 * the network and this one never does.
 */
final class NotCommonPassword implements DataAwareRule, ValidationRule
{
    private const string LIST = __DIR__ . '/../../resources/passwords/common.txt';

    private const int SHORTEST_CONTEXT_WORD = 4;

    /**
     * Process lifetime: the list is a file shipped with the package, the same for every request,
     * so nothing request-derived is kept here.
     *
     * @var array<string, true>|null
     */
    private static ?array $common = null;

    /** @var array<string, mixed> */
    private array $data = [];

    /** @param list<string> $contextFields submitted fields a password must not contain */
    public function __construct(
        private readonly string $serviceName,
        private readonly array $contextFields,
    ) {}

    /** @param array<string, mixed> $data */
    public function setData(array $data): static
    {
        $this->data = $data;

        return $this;
    }

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        // `required` and `string` own those failures; reporting them twice helps nobody.
        if (! is_string($value) || $value === '') {
            return;
        }

        $folded = mb_strtolower($value);

        if (isset(self::common()[$folded]) || $this->isRepetition($folded)) {
            $fail(__('laranail/authkit::messages.password_common'));

            return;
        }

        foreach ($this->contextWords() as $word) {
            if (str_contains($folded, $word)) {
                $fail(__('laranail/authkit::messages.password_contextual'));

                return;
            }
        }
    }

    /** @return array<string, true> */
    private static function common(): array
    {
        if (self::$common === null) {
            $lines = file(self::LIST, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

            if ($lines === false) {
                throw new RuntimeException('The bundled common-password list could not be read: ' . self::LIST);
            }

            self::$common = array_fill_keys($lines, true);
        }

        return self::$common;
    }

    private function isRepetition(string $folded): bool
    {
        if (preg_match('/^(.+?)\1+$/su', $folded, $match) !== 1) {
            return false;
        }

        return mb_strlen($match[1]) <= 4 || isset(self::common()[$match[1]]);
    }

    /** @return list<string> */
    private function contextWords(): array
    {
        $sources = [$this->serviceName];

        foreach ($this->contextFields as $field) {
            $submitted = $this->data[$field] ?? null;

            if (! is_string($submitted)) {
                continue;
            }

            // The domain is shared by everyone on it, so only the local part is the account's own.
            $sources[] = explode('@', $submitted, 2)[0];
        }

        $words = [];

        foreach ($sources as $source) {
            $source = mb_strtolower(trim($source));
            $candidates = [$source, ...(preg_split('/[^\p{L}\p{N}]+/u', $source) ?: [])];

            foreach ($candidates as $candidate) {
                if (mb_strlen($candidate) >= self::SHORTEST_CONTEXT_WORD) {
                    $words[$candidate] = true;
                }
            }
        }

        return array_keys($words);
    }
}
