<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use NoDiscard;
use SensitiveParameter;
use Simtabi\Laranail\AuthKit\Models\OneTimeCode;

/**
 * The seam in front of `Services\OneTimeCodes`, which the provider binds to it.
 *
 * Type against this, not the class: an application replaces or decorates it with
 * `$app->extend(OneTimeCodesInterface::class, fn ($inner) => new MyDecorator($inner))`, and only callers
 * that ask for the interface see the decorator.
 */
interface OneTimeCodesInterface
{
    /**
     * Issue a new code for the identifier, cancelling any code it already holds.
     *
     * The database keeps only a keyed hash. The returned model carries the plain code in
     * `token` so it can be sent to the user; a model read back from the database does not.
     */
    public function generate(string $identifier): OneTimeCode;

    /**
     * Consume the code if it is right, active and under the attempt limit.
     *
     * Every call first reserves an attempt with a bounded increment, so concurrent guesses
     * cannot compare more codes than the limit allows. The right code is then consumed by one
     * conditional delete, so two requests with the same code cannot both succeed. A code whose
     * attempts reach the limit is deleted.
     */
    #[NoDiscard('a verification result that is not acted on lets the request through')]
    public function validate(string $identifier, #[SensitiveParameter] string $token): bool;

    /**
     * The rules a submitted code must satisfy, for a caller that knows which method it is checking.
     *
     * @return list<string>
     */
    public function validationRules(): array;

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
    public function forget(string $identifier): void;
}
