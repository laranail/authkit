<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use DateTimeInterface;
use Illuminate\Database\DatabaseManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Support\Savepoint;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Support\GuardPolicy;
use Simtabi\Laranail\AuthKit\Contracts\TokenContinuityInterface;

/**
 * Copies a token's session state to the token a refresh issued in its place.
 */
final readonly class TokenContinuity implements TokenContinuityInterface
{
    public function __construct(
        private DatabaseManager $db,
        private Repository $config,
        private AccountKey $accounts,
        private GuardPolicy $policy,
    ) {}

    public function continueToken(Authenticatable $user, string $previousTokenId, string $nextTokenId, DateTimeInterface $previousIssuedAt): void
    {
        // Tokens sign in on the primary guard.
        $guard = (string) $this->config->get('laranail.authkit.guard', 'web');

        if ($this->policy->limit(PolicySetting::SessionsIdleLockMinutes, $guard) === null
            && $this->policy->limit(PolicySetting::SessionsAbsoluteLifetimeMinutes, $guard) === null) {
            return;
        }

        $connection = $this->db->connection($this->config->get('laranail.authkit.sessions.connection'));
        $table = (string) $this->config->get('laranail.authkit.sessions.table', 'authkit_session_states');

        // A missing table throws: the refresh must not succeed with its limits dropped.
        Savepoint::around($connection, function () use ($connection, $table, $user, $previousTokenId, $nextTokenId, $previousIssuedAt): void {
            $row = $connection->table($table)->where('credential_key', SessionStates::namedTokenKey($previousTokenId))->first();
            $issued = $previousIssuedAt->getTimestamp();

            // Without a row the predecessor never made a request, so it has been idle since issue.
            $connection->table($table)->updateOrInsert(['credential_key' => SessionStates::namedTokenKey($nextTokenId)], [
                'account_key' => $this->accounts->for($user, (string) $this->config->get('laranail.authkit.guard', 'web')),
                ...$this->accounts->morph($user),
                'started_at'     => (int) ($row->started_at ?? $issued),
                'last_active_at' => (int) ($row->last_active_at ?? min(now()->getTimestamp(), $issued)),
                'locked_at'      => $row->locked_at ?? null,
            ]);
        });
    }
}
