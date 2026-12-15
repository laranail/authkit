<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Support;

use RuntimeException;
use Carbon\CarbonImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\Password\Domain\ValueObjects\Keep;
use Simtabi\Laranail\Password\Domain\Contracts\HistoryRepository;
use Simtabi\Laranail\Password\Domain\ValueObjects\HashedPassword;
use Simtabi\Laranail\Password\Domain\ValueObjects\PasswordOrigin;

/**
 * A history repository whose reads, writes, or both, throw.
 *
 * One class rather than an anonymous one per test: three identical stubs differing only in which
 * method threw meant a change to `HistoryRepository` broke three copies, and the copies had
 * already drifted from the contract's own types before this replaced them.
 */
final class BrokenHistoryRepository implements HistoryRepository
{
    public function __construct(
        private readonly bool $failsOnRead = false,
        private readonly bool $failsOnWrite = false,
    ) {}

    public static function onRead(): self
    {
        return new self(failsOnRead: true);
    }

    public static function onWrite(): self
    {
        return new self(failsOnWrite: true);
    }

    public function record(
        Authenticatable $user,
        HashedPassword $hash,
        Keep $keep,
        ?PasswordOrigin $origin = null,
    ): void {
        if ($this->failsOnWrite) {
            throw new RuntimeException('history store down');
        }
    }

    /** @return list<HashedPassword> */
    public function recent(Authenticatable $user, Keep $keep): array
    {
        if ($this->failsOnRead) {
            throw new RuntimeException('history store down');
        }

        return [];
    }

    /** @return list<CarbonImmutable> */
    public function changedAt(Authenticatable $user, Keep $keep): array
    {
        if ($this->failsOnRead) {
            throw new RuntimeException('history store down');
        }

        return [];
    }

    public function prune(Authenticatable $user, Keep $keep): int
    {
        return 0;
    }

    public function forget(Authenticatable $user): void {}
}
