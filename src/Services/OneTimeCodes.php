<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use NoDiscard;
use SensitiveParameter;
use InvalidArgumentException;
use Simtabi\Laranail\Otp\Codes\Settings;
use Simtabi\Laranail\Otp\Codes\CodeStore;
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
    /**
     * The mechanism is laranail/otp's `CodeStore`, run over authkit's own model and table and fed
     * authkit's own settings, so authkit's configuration, table and stored hashes are unchanged.
     * What stays here is what is authkit's: where the settings come from, the validation rules,
     * and the table check `forget()` makes before a delete.
     */
    private CodeStore $store;

    public function __construct(private Repository $config)
    {
        $this->store = new CodeStore(settings: fn (): Settings => $this->settings(), model: OneTimeCode::class);
    }

    /**
     * Issue a new code for the identifier, cancelling any code it already holds.
     *
     * The database keeps only a keyed hash. The returned model carries the plain code in
     * `token` so it can be sent to the user; a model read back from the database does not.
     */
    public function generate(string $identifier): OneTimeCode
    {
        $code = $this->store->generate(identifier: $identifier);

        assert($code instanceof OneTimeCode);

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
        return $this->store->validate(identifier: $identifier, token: $token);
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

        $this->store->forget(identifier: $identifier);
    }

    private function settings(): Settings
    {
        $key = (string) $this->config->get('app.key');

        return new Settings(length: $this->length(), validity: $this->validity(), characters: $this->characters(), maxAttempts: $this->maxAttempts(), key: $key);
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
