<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Commands;

use Throwable;
use Illuminate\Database\Connection;
use Illuminate\Contracts\Cache\Factory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Database\Schema\Builder as Schema;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Illuminate\Database\ConnectionResolverInterface;
use Simtabi\Laranail\AuthKit\Support\PasswordStates;
use Simtabi\Laranail\Package\Tools\Commands\Command;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\AuthKit\Contracts\SettingsStoreInterface;
use Simtabi\Laranail\Password\Eloquent\Models\PasswordStateRecord;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

/**
 * Says whether this application has what Auth Kit's enabled features need, and what to do if not.
 *
 * It reads only: tables, columns, the user model and a few framework settings. A failure is
 * something an enabled feature cannot work without; a warning is a setting that works but quietly
 * does less than the reader probably expects, such as listing browser sessions with a session
 * driver that keeps none.
 */
final class DoctorCommand extends Command
{
    protected $signature = 'laranail::authkit.doctor';

    protected $description = 'Check that this application has what Auth Kit\'s enabled features need (laranail/authkit).';

    /** @var list<array{string, string, string}> */
    private array $rows = [];

    public function handle(Repository $config, ConnectionResolverInterface $db): int
    {
        $this->rows = [];

        $this->check('Application key', filled($config->get('app.key')), 'APP_KEY is empty: one-time codes and passkey user handles are keyed on it. Run php artisan key:generate.');

        $model = $this->userModel();

        if ($model !== null) {
            $this->checkTable($db, null, $model->getTable(), 'Users table', 'Run php artisan migrate.');
            $this->checkApi($config, $db, $model);
            $this->checkPasskeys($config, $db, $model);
            $this->checkTwoFactor($config, $db);
            $this->checkPasswordChangeStorage($config, $db);
        }

        $this->checkUnicodeNormalization($config);

        if ((bool) $config->get('laranail.authkit.lockout.enabled', true)) {
            $this->checkConfiguredTable($config, $db, 'lockout', 'Account lockout table');
        }

        if ((bool) $config->get('laranail.authkit.suspicious_login.enabled', false)) {
            $this->checkConfiguredTable($config, $db, 'suspicious_login', 'Suspicious-login table');
        }

        $this->checkConfiguredTable($config, $db, 'one_time_codes', 'One-time code table');
        // Every account route checks it, whether or not a session setting is on.
        $this->checkConfiguredTable($config, $db, 'sessions', 'Session state table');
        $this->checkSettingsStore($config);
        $this->checkSingleUseLock($config);

        $this->warnUnless('Session driver', $config->get('session.driver') === 'database', sprintf(
            'The session driver is [%s], so the API lists no browser sessions and answers supported: false. Use the database driver to list them.',
            (string) $config->get('session.driver'),
        ));
        $this->warnUnless('Mail', ! in_array($config->get('mail.default'), ['log', 'array'], true), sprintf(
            'The default mailer is [%s]: verification links, reset links and codes are not delivered to anyone.',
            (string) $config->get('mail.default'),
        ));
        $this->warnUnless('Cache', $config->get('cache.default') !== 'array', 'The cache store is [array], which forgets everything between requests: two-factor challenges, passkey ceremonies and password confirmations cannot be completed.');

        $this->table(['Check', 'Status', 'Detail'], $this->rows);

        $failed = count(array_filter($this->rows, static fn (array $row): bool => $row[1] === 'fail'));

        if ($failed > 0) {
            $this->error(sprintf('%d check(s) failed.', $failed));

            return self::FAILURE;
        }

        $this->info('Every enabled feature has what it needs.');

        return self::SUCCESS;
    }

    private function userModel(): ?Model
    {
        try {
            $class = UserModelResolver::resolve();
        } catch (Throwable $exception) {
            $this->check('User model', false, $exception->getMessage());

            return null;
        }

        $this->check('User model', true, $class);

        $model = new $class;

        return $model instanceof Model ? $model : null;
    }

    private function checkApi(Repository $config, ConnectionResolverInterface $db, Model $model): void
    {
        if (! (bool) $config->get('laranail.authkit.api.enabled', true) || $config->get('laranail.authkit.tokens.driver', 'sanctum') !== 'sanctum') {
            return;
        }

        $this->check('Sanctum tokens on the user model', method_exists($model, 'createToken'), sprintf(
            'The REST API issues Sanctum tokens, so [%s] must use Laravel\Sanctum\HasApiTokens.',
            $model::class,
        ));
        $this->checkTable($db, null, 'personal_access_tokens', 'Token table', 'Run php artisan migrate.');
    }

    private function checkPasskeys(Repository $config, ConnectionResolverInterface $db, Model $model): void
    {
        if (! in_array('passkeys', (array) $config->get('laranail.authkit.fortify.features', []), true)) {
            return;
        }

        // A warning, not a failure: everything else works, and only passkeys do not.
        $this->warnUnless('Passkeys on the user model', $model instanceof PasskeyUser, sprintf(
            'Passkeys are on, but [%s] does not implement Laravel\Fortify\Contracts\PasskeyUser with Simtabi\Laranail\AuthKit\PasskeyAuthenticatable. Add them, or take passkeys out of laranail.authkit.fortify.features.',
            $model::class,
        ));
        $this->checkTable($db, null, 'passkeys', 'Passkey table', 'Run php artisan migrate.');
    }

    private function checkTwoFactor(Repository $config, ConnectionResolverInterface $db): void
    {
        if (! (bool) $config->get('laranail.authkit.two_factor.enabled', false)) {
            return;
        }

        $table = (string) $config->get('laranail.authkit.two_factor.table', 'users');
        $schema = $this->schema($db, null);
        $missing = $schema === null ? ['(no connection)'] : array_values(array_filter(
            ['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at', 'two_factor_method'],
            static fn (string $column): bool => ! $schema->hasColumn($table, $column),
        ));

        $this->check('Two-factor columns', $missing === [], sprintf('[%s] lacks %s. Run php artisan migrate.', $table, implode(', ', $missing)));
    }

    /**
     * Single-use two-factor codes/challenges and identity-link intents need an atomic cache lock.
     *
     * A store without `LockProvider` used to degrade silently, leaving a concurrent double-spend
     * window. Runtime now fails closed by default, so a lockless store is a failed check rather than
     * a warning; an operator who explicitly opted out sees the reduced guarantee as a warning.
     */
    private function checkSingleUseLock(Repository $config): void
    {
        $required = (bool) $config->get('laranail.authkit.single_use.require_lock', true);

        try {
            $store = $this->laravel->make(Factory::class)->store()->getStore();
        } catch (Throwable $exception) {
            $this->check('Cache locking', false, sprintf('The cache store could not be resolved: %s', $exception->getMessage()));

            return;
        }

        if ($store instanceof LockProvider) {
            $this->check('Cache locking', true, '');

            return;
        }

        $name = str_contains($store::class, '@anonymous') ? 'custom cache store' : $store::class;
        $problem = sprintf(
            'The cache store [%s] cannot provide atomic locks, so single-use two-factor codes, challenges and identity-link intents cannot be consumed safely. Use a lock-capable store (array, database, file, redis or memcached)',
            $name,
        );

        if ($required) {
            $this->check('Cache locking', false, $problem . ', or set laranail.authkit.single_use.require_lock=false to accept concurrent reuse.');
        } else {
            $this->warnUnless('Cache locking', false, $problem . '; single_use.require_lock is false, so those flows run unlocked and concurrent reuse is possible.');
        }
    }

    /** Asked of the normaliser itself, so the doctor and a sign-in can never disagree on intl. */
    private function checkUnicodeNormalization(Repository $config): void
    {
        if (! (bool) $config->get('laranail.authkit.passwords.normalize_unicode', false)) {
            return;
        }

        try {
            $this->laravel->make(PasswordNormalizerInterface::class)->normalize('doctor');
            $this->check('Unicode normalisation', true, '');
        } catch (Throwable $exception) {
            $this->check('Unicode normalisation', false, $exception->getMessage());
        }
    }

    private function checkPasswordChangeStorage(Repository $config, ConnectionResolverInterface $db): void
    {
        if (! (bool) $config->get('laranail.authkit.passwords.require_change_when_breached', false)) {
            return;
        }

        // The state row laranail/password keeps, which is where the flag lives when it is installed.
        if (PasswordStates::store($this->laravel) !== null) {
            $state = new PasswordStateRecord;

            $this->checkTable($db, $state->getConnectionName(), $state->getTable(), 'Password state table', 'Run php artisan migrate.');

            return;
        }

        $this->check('Password-change storage', false, 'Nothing stores the flag, so a breached password flags no one. Install laranail/password and run php artisan migrate.');
    }

    private function checkConfiguredTable(Repository $config, ConnectionResolverInterface $db, string $key, string $label): void
    {
        $connection = $config->get("laranail.authkit.{$key}.connection");

        $this->checkTable(
            $db,
            is_string($connection) ? $connection : null,
            (string) $config->get("laranail.authkit.{$key}.table"),
            $label,
            'Run php artisan migrate.',
        );
    }

    private function checkTable(ConnectionResolverInterface $db, ?string $connection, string $table, string $label, string $remedy): void
    {
        $schema = $this->schema($db, $connection);

        if ($schema === null) {
            $this->check($label, false, sprintf('The [%s] connection could not be reached.', $connection ?? 'default'));

            return;
        }

        $this->check($label, $schema->hasTable($table), sprintf('Table [%s] is missing. %s', $table, $remedy));
    }

    private function schema(ConnectionResolverInterface $db, ?string $connection): ?Schema
    {
        try {
            $resolved = $db->connection($connection);

            return $resolved instanceof Connection ? $resolved->getSchemaBuilder() : null;
        } catch (Throwable) {
            // An outage reads as unavailable, never as "not installed".
            return null;
        }
    }

    /** The store policy values are read from answers, so an outage or a missing package shows here. */
    private function checkSettingsStore(Repository $config): void
    {
        try {
            $this->laravel->make(SettingsStoreInterface::class)
                ->find(PolicySetting::LockoutMaxAttempts->value);
            $this->check('Settings store', true, '');
        } catch (Throwable $exception) {
            $this->check('Settings store', false, sprintf(
                'settings.store is [%s] and could not be read: %s Policy values fall back to the config file.',
                (string) $config->get('laranail.authkit.settings.store'),
                $exception->getMessage(),
            ));
        }
    }

    private function check(string $label, bool $passed, string $problem): void
    {
        $this->rows[] = [$label, $passed ? 'ok' : 'fail', $passed ? '' : $problem];
    }

    private function warnUnless(string $label, bool $passed, string $problem): void
    {
        $this->rows[] = [$label, $passed ? 'ok' : 'warn', $passed ? '' : $problem];
    }
}
