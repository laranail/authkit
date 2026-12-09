<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Database\QueryException;
use Simtabi\Laranail\AuthKit\Support\Savepoint;

// A pure predicate, so a SQLite leg proves what MySQL and PostgreSQL get: the only check here that
// can fail for a driver the current run has no server for.
it('opens a savepoint only on PostgreSQL inside a transaction', function (string $driver, int $level, bool $needed): void {
    expect(Savepoint::needed($driver, $level))->toBe($needed);
})->with([
    'pgsql in a transaction'   => ['pgsql', 1, true],
    'pgsql, nested'            => ['pgsql', 2, true],
    'pgsql, no transaction'    => ['pgsql', 0, false],
    'mysql in a transaction'   => ['mysql', 1, false],
    'mariadb in a transaction' => ['mariadb', 1, false],
    'sqlite in a transaction'  => ['sqlite', 1, false],
]);

it('leaves the caller\'s transaction usable after a statement fails', function (): void {
    $user = User::factory()->create();

    // The database refresh opened the transaction this test runs in. Without one there is nothing to protect.
    expect(DB::transactionLevel())->toBeGreaterThan(0);

    expect(fn (): int => Savepoint::around(DB::connection(), fn (): int => DB::table('authkit_no_such_table')->count()))
        ->toThrow(QueryException::class, 'authkit_no_such_table');

    // Without the savepoint, PostgreSQL answers this with 25P02: the transaction is aborted.
    expect(DB::table('users')->where('id', $user->getKey())->exists())->toBeTrue();
});

it('returns what the operation returns', function (): void {
    User::factory()->create();

    expect(Savepoint::around(DB::connection(), static fn (): string => 'kept'))->toBe('kept');
});
