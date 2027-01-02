<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/**
 * `accountable` morph columns beside the account digest, and soft deletes on the record tables.
 *
 * One-time codes, session states and lockout counters are not soft deleted: destroying them is how
 * a code is spent and a session is ended. Passkeys already name their owner in `passkeyable`.
 */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.accountable_columns')] class extends Migration
{
    public function up(): void
    {
        foreach ($this->tables() as [$connection, $name, $morphs, $softDeletes]) {
            $schema = Schema::connection($connection);

            if (! $schema->hasTable($name)) {
                continue;
            }

            if ($morphs && ! $schema->hasColumn($name, 'accountable_id')) {
                $schema->table($name, function (Blueprint $table): void {
                    // A string, so integer, UUID and ULID keys all fit.
                    $table->string('accountable_type')->nullable();
                    $table->string('accountable_id', 64)->nullable();

                    // Unnamed: the table name is configurable, and an explicit name would collide.
                    $table->index(['accountable_type', 'accountable_id']);
                });
            }

            if ($softDeletes && ! $schema->hasColumn($name, 'deleted_at')) {
                $schema->table($name, function (Blueprint $table): void {
                    $table->softDeletes();
                });
            }
        }
    }

    public function down(): void
    {
        foreach ($this->tables() as [$connection, $name, $morphs, $softDeletes]) {
            $schema = Schema::connection($connection);

            if ($morphs && $schema->hasColumn($name, 'accountable_id')) {
                $schema->table($name, function (Blueprint $table): void {
                    $table->dropIndex(['accountable_type', 'accountable_id']);
                    $table->dropColumn(['accountable_type', 'accountable_id']);
                });
            }

            if ($softDeletes && $schema->hasColumn($name, 'deleted_at')) {
                $schema->table($name, function (Blueprint $table): void {
                    $table->dropSoftDeletes();
                });
            }
        }
    }

    /** @return list<array{0: ?string, 1: string, 2: bool, 3: bool}> connection, table, morphs, soft deletes */
    private function tables(): array
    {
        $configured = static fn (string $feature, string $default, bool $softDeletes): array => [
            config("laranail.authkit.{$feature}.connection"),
            config("laranail.authkit.{$feature}.table", $default),
            true,
            $softDeletes,
        ];

        return [
            $configured('lockout', 'authkit_account_lockouts', false),
            $configured('sessions', 'authkit_session_states', false),
            $configured('suspicious_login', 'authkit_login_attempts', true),
            $configured('usernames', 'authkit_username_history', true),
            $configured('security_questions', 'authkit_security_answers', true),
            [null, 'passkeys', false, true],
        ];
    }
};
