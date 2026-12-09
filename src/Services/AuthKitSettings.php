<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Throwable;
use UnexpectedValueException;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Contracts\SettingsStoreInterface;
use Simtabi\Laranail\AuthKit\Contracts\AuthKitSettingsInterface;

final class AuthKitSettings implements AuthKitSettingsInterface
{
    /** A throttle's stored budget stays within these: never zero, never more than a day's window. */
    private const array THROTTLE_ATTEMPTS = [1, 10_000];

    private const array THROTTLE_DECAY_MINUTES = [1, 1_440];

    public function __construct(
        private Repository $config,
        private SettingsStoreInterface $store,
        private ExceptionHandler $exceptions,
    ) {}

    public function integer(PolicySetting $setting): ?int
    {
        $configured = $this->config->get('laranail.authkit.' . $setting->value);
        $configured = is_numeric($configured) ? (int) $configured : null;
        [$minimum, $maximum] = $setting->bounds() ?? [PHP_INT_MIN, PHP_INT_MAX];

        return $this->storedInteger($setting->value, $minimum, $maximum) ?? $configured;
    }

    public function boolean(PolicySetting $setting, bool $default): bool
    {
        $stored = $this->stored($setting->value);

        if ($stored !== null) {
            $flag = filter_var($stored, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);

            if ($flag !== null) {
                return $flag;
            }

            $this->ignored($setting->value, 'not true or false');
        }

        return (bool) $this->config->get('laranail.authkit.' . $setting->value, $default);
    }

    public function throttle(string $name, int $maxAttempts, int $decayMinutes): array
    {
        $configured = $this->config->get("laranail.authkit.throttles.{$name}");

        // Only a throttle the config lists can be changed from the store, so a stored key cannot
        // invent a budget for a limiter that does not read one.
        if (! is_array($configured)) {
            return ['max_attempts' => $maxAttempts, 'decay_minutes' => $decayMinutes];
        }

        return [
            'max_attempts' => $this->storedInteger("throttles.{$name}.max_attempts", ...self::THROTTLE_ATTEMPTS)
                ?? max(1, (int) ($configured['max_attempts'] ?? $maxAttempts)),
            'decay_minutes' => $this->storedInteger("throttles.{$name}.decay_minutes", ...self::THROTTLE_DECAY_MINUTES)
                ?? max(1, (int) ($configured['decay_minutes'] ?? $decayMinutes)),
        ];
    }

    private function storedInteger(string $key, int $minimum, int $maximum): ?int
    {
        $stored = $this->stored($key);

        if ($stored === null) {
            return null;
        }

        if (is_bool($stored) || filter_var($stored, FILTER_VALIDATE_INT) === false) {
            $this->ignored($key, 'not a whole number');

            return null;
        }

        return min($maximum, max($minimum, (int) $stored));
    }

    /** The store's value, or null when it holds none or cannot be read, which is reported. */
    private function stored(string $key): mixed
    {
        try {
            return $this->store->find($key);
        } catch (Throwable $exception) {
            $this->exceptions->report($exception);

            return null;
        }
    }

    private function ignored(string $key, string $why): void
    {
        $this->exceptions->report(new UnexpectedValueException(sprintf(
            'laranail/authkit ignored the stored value of %s (%s) and used the config file instead.',
            $key,
            $why,
        )));
    }
}
