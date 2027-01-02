<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests;

use ReflectionClass;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\Http;
use Laravel\Fortify\FortifyServiceProvider;
use Laravel\Sanctum\SanctumServiceProvider;
use Orchestra\Testbench\TestCase as BaseTestCase;
use Simtabi\Laranail\Otp\Providers\OtpServiceProvider;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;
use Simtabi\Laranail\Password\Providers\PasswordServiceProvider;

abstract class TestCase extends BaseTestCase
{
    /** The body Have I Been Pwned's range API answers with: `SUFFIX:COUNT` lines, or nothing. */
    protected string $pwnedRangeBody = '';

    /** Its status: anything but 2xx stands for an outage. */
    protected int $pwnedRangeStatus = 200;

    /**
     * No test reaches the network. The default password policy asks Have I Been Pwned about every
     * new password, so the range API answers "not found" here unless a test fakes a hit itself,
     * and any other outbound request fails the test that made it.
     */
    protected function setUp(): void
    {
        parent::setUp();

        Http::preventStrayRequests();
        // A closure rather than a fixed body: a stub registered here matches before any a test
        // adds later, so a test fakes a breach hit by setting $pwnedRangeBody instead.
        Http::fake(['api.pwnedpasswords.com/range/*' => fn () => Http::response($this->pwnedRangeBody, $this->pwnedRangeStatus)]);
    }

    protected function getPackageProviders($app): array
    {
        return [
            FortifyServiceProvider::class,
            SanctumServiceProvider::class,
            AuthKitServiceProvider::class,
            OtpServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        // Generated per run rather than a literal: a scanner cannot tell a placeholder key from a
        // real one, and this line blocks any commit that touches this file.
        $app['config']->set('app.key', 'base64:' . base64_encode(random_bytes(32)));
        // Fortify copies `app.key` into the passkey user-handle secret while it registers, which in
        // Testbench is before this method runs. An application's config files load first, so this
        // only restores the order production already has.
        $app['config']->set('passkeys.user_handle_secret', $app['config']->get('app.key'));
        $app['config']->set('database.default', 'testing');

        $driver = getenv('DB_CONNECTION') ?: 'sqlite';
        $connection = $app['config']->get("database.connections.{$driver}", []);
        $connection['driver'] = $driver;

        if ($driver === 'sqlite') {
            $connection['database'] = getenv('DB_DATABASE') ?: ':memory:';
            $connection['prefix'] = '';
            $connection['foreign_key_constraints'] = true;
        }

        $app['config']->set('database.connections.testing', $connection);

        $app['config']->set('auth.providers.users.model', User::class);
    }

    protected function defineDatabaseMigrations(): void
    {
        \Orchestra\Testbench\load_migration_paths($this->app, [
            dirname(__DIR__) . '/vendor/orchestra/testbench-core/laravel/migrations',
            dirname(__DIR__) . '/vendor/laravel/fortify/database/migrations',
            // The package's own migrations are not listed: its provider loads them, as it does in
            // an application, so the suite runs on exactly what `php artisan migrate` creates.
            dirname(__DIR__) . '/vendor/laravel/sanctum/database/migrations',
            dirname(__DIR__) . '/workbench/database/migrations',
            // laranail/password is optional in an application, so only PasswordHistoryTest
            // registers its provider. A database migrated once per process (MySQL, MariaDB,
            // PostgreSQL, a SQLite file) is migrated by whichever test touches it first, so the
            // table comes from here rather than from that file's provider.
            dirname((string) new ReflectionClass(PasswordServiceProvider::class)->getFileName(), 3) . '/database/migrations',
        ]);
    }
}
