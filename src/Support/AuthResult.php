<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use LogicException;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\AuthStatus;

class AuthResult
{
    private function __construct(
        public AuthStatus $status,
        public ?Authenticatable $user = null,
        public ?int $retryAfterSeconds = null,
    ) {}

    public static function passed(Authenticatable $user): self
    {
        return new self(status: AuthStatus::Passed, user: $user);
    }

    public static function failed(): self
    {
        return new self(status: AuthStatus::Failed);
    }

    public static function throttled(int $retryAfterSeconds): self
    {
        return new self(status: AuthStatus::Throttled, retryAfterSeconds: $retryAfterSeconds);
    }

    public static function locked(int $retryAfterSeconds): self
    {
        return new self(status: AuthStatus::Locked, retryAfterSeconds: $retryAfterSeconds);
    }

    /**
     * The user this result passed with.
     *
     * `$user` is nullable because three of the four named constructors carry none, which is right
     * for the shape -- but it left every passed path reading `?Authenticatable`, six findings and
     * six places where a refused login reaching this code would have been a TypeError inside a
     * service rather than a diagnosable failure. `passed()` is the only constructor that sets it,
     * so this is total on a passed result and says so for every other.
     *
     * `$user` stays public and unchanged; this is an accessor beside it, not a replacement.
     */
    public function authenticated(): Authenticatable
    {
        if ($this->user === null) {
            throw new LogicException(sprintf(
                'laranail/authkit read the user of a [%s] authentication result; only a passed '
                . 'result carries one.',
                $this->status->name,
            ));
        }

        return $this->user;
    }

    public function isPassed(): bool
    {
        return $this->status === AuthStatus::Passed;
    }
}
