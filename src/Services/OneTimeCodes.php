<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use NoDiscard;
use RuntimeException;
use SensitiveParameter;
use InvalidArgumentException;
use Illuminate\Support\Carbon;
use Illuminate\Contracts\Config\Repository;
use Simtabi\Laranail\AuthKit\Models\OneTimeCode;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;

/**
 * An identifier-keyed store of expiring one-time codes with a per-code attempt budget.
 *
 * Not TOTP. `Services\TwoFactorAuthentication` owns the time-based codes an authenticator app
 * derives from a shared secret; this issues a code the application delivers and the user types
 * back, which is what an emailed or texted factor and a code sign-in are built on.
 *
 * Every setting is read at call time from the injected repository, never captured in the
 * constructor. laranail/otp bound this as a singleton over five constructor scalars, so a test or
 * an application that changed a setting afterwards kept the values resolved first -- which is why
 * its own suite needed a forgetInstance()/clearResolvedInstance() helper at eight call sites.
 */
final class OneTimeCodes implements OneTimeCodesInterface
{
    public function __construct(private Repository $config) {}

    /**
     * Issue a new code for the identifier, cancelling any code it already holds.
     *
     * The database keeps only a keyed hash. The returned model carries the plain code in
     * `token` so it can be sent to the user; a model read back from the database does not.
     */
    public function generate(string $identifier): OneTimeCode
    {
        $token = $this->createRandomToken();

        OneTimeCode::query()->where(column: 'identifier', operator: '=', value: $identifier)->delete();

        $code = OneTimeCode::create(attributes: [
            'identifier' => $identifier,
            'token'      => $this->hash(identifier: $identifier, token: $token),
            'expires_at' => Carbon::now()->addMinutes(value: $this->validity()),
        ]);

        $code->setRawAttributes(attributes: ['token' => $token] + $code->getAttributes(), sync: true);

        return $code;
    }

    /**
     * Consume the code if it is right, active and under the attempt limit.
     *
     * Every call first reserves an attempt with a bounded increment, so concurrent guesses
     * cannot compare more codes than the limit allows. The right code is then consumed by one
     * conditional delete, so two requests with the same code cannot both succeed. A code whose
     * attempts reach the limit is deleted.
     */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function validate(string $identifier, #[SensitiveParameter] string $token): bool
    {
        // A code read off a phone is typed as "123 456" or "123-456"; the separators are not part
        // of it. Stripped before the reservation, so a spaced right code is still right.
        $token = $this->withoutSeparators($token);

        // Read once, so a setting changed between the two comparisons cannot let a code through
        // that the reservation had already counted as over budget.
        $maxAttempts = $this->maxAttempts();

        $reserved = OneTimeCode::query()
            ->active()
            ->where(column: 'identifier', operator: '=', value: $identifier)
            ->where(column: 'attempts', operator: '<', value: $maxAttempts)
            ->increment(column: 'attempts');

        if ($reserved === 0) {
            $this->deleteExhausted(identifier: $identifier, maxAttempts: $maxAttempts);

            return false;
        }

        $consumed = OneTimeCode::query()
            ->active()
            ->where(column: 'identifier', operator: '=', value: $identifier)
            ->where(column: 'token', operator: '=', value: $this->hash(identifier: $identifier, token: $token))
            ->where(column: 'attempts', operator: '<=', value: $maxAttempts)
            ->delete();

        if ($consumed > 0) {
            return true;
        }

        $this->deleteExhausted(identifier: $identifier, maxAttempts: $maxAttempts);

        return false;
    }

    /**
     * The rules a submitted code must satisfy, for a caller that knows which method it is checking.
     *
     * Spaces and hyphens between characters are allowed, unless the configured alphabet uses them:
     * the code is exactly `length` characters once they are removed, which validate() does too.
     *
     * @return list<string>
     */
    public function validationRules(): array
    {
        $length = $this->length();
        $separators = $this->separatorClass();

        if ($separators === '') {
            return ['required', 'string', 'min:' . $length, 'max:' . $length];
        }

        return [
            'required',
            'string',
            'min:' . $length,
            'max:' . (2 * $length),
            sprintf('regex:/^[%1$s]*(?:[^%1$s][%1$s]*){%2$d}$/u', $separators, $length),
        ];
    }

    /**
     * Drop any code held for an identifier, without consuming one.
     *
     * Called where an outstanding code must not outlive the thing it was issued against: disabling
     * the factor, deleting the account, and a delivery that failed after the row was written.
     *
     * The table is checked rather than the failure caught. An application that set
     * `run_migrations` false and never published this migration does not have the table -- and `DeleteUser`
     * runs inside a transaction, where a failed statement aborts the whole transaction on
     * PostgreSQL, so catching afterwards would take the account deletion down with it.
     */
    public function forget(string $identifier): void
    {
        $model = new OneTimeCode;

        if (! $model->getConnection()->getSchemaBuilder()->hasTable($model->getTable())) {
            return;
        }

        OneTimeCode::query()->where(column: 'identifier', operator: '=', value: $identifier)->delete();
    }

    private function deleteExhausted(string $identifier, int $maxAttempts): void
    {
        OneTimeCode::query()
            ->where(column: 'identifier', operator: '=', value: $identifier)
            ->where(column: 'attempts', operator: '>=', value: $maxAttempts)
            ->delete();
    }

    private function hash(string $identifier, #[SensitiveParameter] string $token): string
    {
        $key = (string) $this->config->get('app.key');

        if ($key === '') {
            throw new RuntimeException(message: 'The application key [app.key] is not set; one-time codes cannot be stored safely.');
        }

        return hash_hmac(algo: 'sha256', data: $identifier . "\0" . $token, key: $key);
    }

    private function createRandomToken(): string
    {
        $characters = mb_str_split(string: $this->characters());
        $last = count(value: $characters) - 1;
        $length = $this->length();
        $token = '';

        for ($i = 0; $i < $length; $i++) {
            $token .= $characters[random_int(min: 0, max: $last)];
        }

        return $token;
    }

    /**
     * The separators a person may type between characters, as a regex class body: whitespace and
     * the hyphen, less any the alphabet itself uses, which then belong to the code.
     */
    private function separatorClass(): string
    {
        $alphabet = $this->characters();

        return (preg_match('/\s/u', $alphabet) === 1 ? '' : '\s') . (str_contains($alphabet, '-') ? '' : '\-');
    }

    private function withoutSeparators(#[SensitiveParameter] string $token): string
    {
        $separators = $this->separatorClass();

        return $separators === '' ? $token : (preg_replace('/[' . $separators . ']+/u', '', $token) ?? $token);
    }

    private function length(): int
    {
        return $this->positiveInteger(key: 'laranail.authkit.one_time_codes.length');
    }

    private function validity(): int
    {
        return $this->positiveInteger(key: 'laranail.authkit.one_time_codes.validity_minutes');
    }

    private function maxAttempts(): int
    {
        return $this->positiveInteger(key: 'laranail.authkit.one_time_codes.max_attempts');
    }

    private function characters(): string
    {
        $characters = (string) $this->config->get('laranail.authkit.one_time_codes.characters');

        if ($characters === '') {
            throw new InvalidArgumentException(message: 'Configuration value [laranail.authkit.one_time_codes.characters] must not be empty.');
        }

        return $characters;
    }

    /**
     * Read a setting that must be a whole number of at least 1.
     *
     * Values set in .env arrive as strings ("8"), and the shipped config deliberately does not
     * cast them, so an invalid value reaches this check instead of being coerced past it.
     */
    private function positiveInteger(string $key): int
    {
        $value = filter_var(
            value: $this->config->get($key),
            filter: FILTER_VALIDATE_INT,
            options: ['options' => ['min_range' => 1]],
        );

        if ($value === false) {
            throw new InvalidArgumentException(message: "Configuration value [{$key}] must be a positive integer.");
        }

        return $value;
    }
}
