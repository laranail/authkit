<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use RuntimeException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * One answer to "which account is this", shared by every feature that must agree on it.
 *
 * It was `AccountLockout::keyFor()`, which `LoginRiskAssessor` already reached through the lockout
 * service to avoid reimplementing it. A third and fourth caller are coming -- a code is bound to an
 * account, and account state is cleared on deletion -- and routing those through the lockout service
 * would make a feature that can be switched off the owner of a definition that cannot.
 *
 * `AccountLockout::keyFor()` is retained and forwards here, so no caller changed.
 *
 * Stable across addresses, identifier aliases, and Eloquent guards over the same physical account:
 * an Eloquent user is keyed by connection, table, key name and key, so two models over one row agree
 * and the same id in two tables does not; anything else is keyed by its guard's provider and class.
 */
final class AccountKey
{
    public function __construct(private Repository $config) {}

    public function for(Authenticatable $user, string $guard): string
    {
        $identity = $user instanceof Model
            ? ['model', $user->getConnection()->getName(), $user->getTable(), $user->getKeyName()]
            : ['provider', $this->config->get('auth.guards.' . $guard . '.provider', $guard), $user::class];

        return hash('sha256', json_encode([...$identity, (string) ($user instanceof Model ? $user->getKey() : $user->getAuthIdentifier())], JSON_THROW_ON_ERROR));
    }

    /**
     * The `accountable` columns for a row about this account; nulls when it is not a model.
     *
     * @return array{accountable_type: ?string, accountable_id: ?string}
     */
    public function morph(?Authenticatable $user): array
    {
        return $user instanceof Model
            ? ['accountable_type' => $user->getMorphClass(), 'accountable_id' => (string) $user->getKey()]
            : ['accountable_type' => null, 'accountable_id' => null];
    }

    /**
     * A stable key for an identifier that resolved no account.
     *
     * Account lockout records a failure for an unknown identifier under a decoy counter, so a
     * known and an unknown identifier cross the threshold with the same response and no
     * enumeration oracle appears. The key is keyed with `app.key` and namespaced away from
     * `for()`'s model identity: the lockout table then holds neither the submitted identifier nor
     * an unkeyed digest a database copy could be guessed against, and a decoy can never collide
     * with a real account's counter. Lowercasing and trimming make the decoy agree with the
     * request throttle's normalisation of the submitted identifier.
     */
    public function forUnknownIdentifier(string $identifier, string $guard): string
    {
        $key = (string) $this->config->get('app.key');

        if ($key === '') {
            throw new RuntimeException('The application key [app.key] is not set; account lockout cannot key an unknown identifier safely.');
        }

        return hash_hmac('sha256', implode("\0", [
            'authkit.unknown-identifier.v1',
            $guard,
            mb_strtolower(trim($identifier)),
        ]), $key);
    }
}
