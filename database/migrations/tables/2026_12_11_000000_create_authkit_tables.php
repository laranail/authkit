<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/**
 * The tables authkit keeps for itself: account lockouts, one-time codes, passkeys, session states
 * and login attempts.
 *
 * One file where there used to be five (one per feature, from 0.1.0 to 0.3.0). The columns, the
 * configurable table names and the configurable connections are unchanged. Each table is created
 * only when it is missing, so an application that already ran the five earlier files finds every
 * table present and this migration changes nothing, and running it twice is safe.
 *
 * Loaded by `php artisan migrate`. The five earlier publish tags still work and publish this file.
 * `down()` drops all five tables.
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.tables')] class extends Migration
{
    public function up(): void
    {
        $this->createAccountLockouts();
        $this->createOneTimeCodes();
        $this->createPasskeys();
        $this->createSessionStates();
        $this->createLoginAttempts();
        $this->createUsernameHistory();
    }

    public function down(): void
    {
        $this->dropConfigured('usernames', 'authkit_username_history');
        $this->dropConfigured('suspicious_login', 'authkit_login_attempts');
        $this->dropConfigured('sessions', 'authkit_session_states');
        Schema::dropIfExists('passkeys');
        $this->dropConfigured('one_time_codes', 'authkit_one_time_codes');
        $this->dropConfigured('lockout', 'authkit_account_lockouts');
    }

    private function createAccountLockouts(): void
    {
        $connection = config('laranail.authkit.lockout.connection');
        $name = config('laranail.authkit.lockout.table', 'authkit_account_lockouts');

        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)->create($name, function (Blueprint $table): void {
            $table->string('account_key', 64)->primary();
            $table->unsignedInteger('failed_attempts')->default(0);
            $table->unsignedBigInteger('locked_until')->nullable();
        });
    }

    private function createOneTimeCodes(): void
    {
        $connection = config('laranail.authkit.one_time_codes.connection');
        $name = config('laranail.authkit.one_time_codes.table', 'authkit_one_time_codes');

        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)->create($name, function (Blueprint $table): void {
            $table->bigIncrements('id');

            // Opaque to this table: the caller decides what an identifier is, and authkit's own
            // callers pass a keyed digest rather than an address or a phone number.
            $table->string('identifier')->index();

            // A 64-character hex HMAC of the identifier and the code, keyed with app.key.
            // Never the code itself, and not reversible into it.
            $table->string('token');

            // The per-code attempt budget. Without it a six-digit code is found by guessing.
            $table->unsignedSmallInteger('attempts')->default(0);

            $table->timestamp('expires_at')->index();
            $table->timestamps();

            // The indexes are left unnamed on purpose: the table name is configurable, and an
            // explicitly named index would collide the moment two connections configure the
            // same override.
        });
    }

    private function createPasskeys(): void
    {
        if (Schema::hasTable('passkeys')) {
            return;
        }

        Schema::create(table: 'passkeys', callback: function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->morphs(name: 'passkeyable');
            $table->string(column: 'name');
            $table->string(column: 'credential_id')->unique();
            $table->json(column: 'credential');
            $table->timestamp(column: 'last_used_at')->nullable();
            $table->timestamps();
        });
    }

    private function createSessionStates(): void
    {
        $connection = config('laranail.authkit.sessions.connection');
        $name = config('laranail.authkit.sessions.table', 'authkit_session_states');

        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)->create($name, function (Blueprint $table): void {
            // Digests only: a SHA-256 of the token or session, and of the account. No token,
            // session id or user id is stored here.
            $table->string('credential_key', 64)->primary();
            $table->string('account_key', 64)->index();
            $table->unsignedBigInteger('started_at');
            $table->unsignedBigInteger('last_active_at');
            $table->unsignedBigInteger('locked_at')->nullable();
        });
    }

    private function createLoginAttempts(): void
    {
        $connection = config('laranail.authkit.suspicious_login.connection');
        $name = config('laranail.authkit.suspicious_login.table', 'authkit_login_attempts');

        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)->create($name, function (Blueprint $table): void {
            $table->bigIncrements('id');

            // The same digest lockout keys its counter on, so both features agree on what
            // "the same account" is across IPs, identifier aliases and Eloquent guards.
            $table->string('account_key', 64);
            $table->string('guard', 64);

            // Keyed SHA-256 digests of the address and the client string, never the values.
            // Every signal needs equality only, which a digest supports, so retaining the
            // originals would add disclosure without adding capability.
            $table->string('ip_hash', 64)->nullable();
            $table->string('device_hash', 64)->nullable();

            $table->boolean('successful');
            $table->unsignedSmallInteger('risk_score')->default(0);
            $table->json('reasons')->nullable();

            // A Unix timestamp rather than a datetime, matching the lockout table, so the
            // comparisons behave identically on every supported driver.
            $table->unsignedBigInteger('occurred_at');

            $table->index(['account_key', 'successful'], 'authkit_login_attempts_account_successful');
            $table->index(['account_key', 'occurred_at'], 'authkit_login_attempts_account_occurred');
            $table->index('occurred_at', 'authkit_login_attempts_occurred');
        });
    }

    private function createUsernameHistory(): void
    {
        $connection = config('laranail.authkit.usernames.connection');
        $name = config('laranail.authkit.usernames.table', 'authkit_username_history');

        if (Schema::connection($connection)->hasTable($name)) {
            return;
        }

        Schema::connection($connection)->create($name, function (Blueprint $table): void {
            $table->bigIncrements('id');

            // The same digest lockout and the session states key on, so every feature agrees on
            // what "the same account" is across addresses, identifier aliases and guards.
            $table->string('account_key', 64);

            // In clear, unlike every other value in these tables, and deliberately: the question
            // asked of this one is "did another account hold this handle recently?", which is about
            // the handle. A digest would answer equality against a guess and nothing more, while
            // making the row unreadable to the operator who has to explain a refusal.
            $table->string('username');

            // A Unix timestamp, as the lockout and session tables use, so the window comparison
            // behaves identically on every supported driver.
            $table->unsignedBigInteger('released_at');

            // The reserve lookup is (username, released_at); the timeline and the forget are by
            // account. Left unnamed, because the table name is configurable and an explicit name
            // would collide the moment two connections configure the same override.
            $table->index(['username', 'released_at']);
            $table->index('account_key');
        });
    }

    /** Drop the table a feature's config names, on the connection it names. */
    private function dropConfigured(string $feature, string $default): void
    {
        Schema::connection(config("laranail.authkit.{$feature}.connection"))
            ->dropIfExists(config("laranail.authkit.{$feature}.table", $default));
    }
};
