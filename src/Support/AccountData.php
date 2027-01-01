<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Closure;
use InvalidArgumentException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\Authenticatable;

/** What an account's owner is given when they ask for their data. */
final class AccountData
{
    public const string ACCOUNT = 'account';

    /** Columns that prove identity rather than describe a person, dropped even where the model shows them. */
    private const array CREDENTIALS = ['password', 'remember_token', 'two_factor_secret', 'two_factor_recovery_codes'];

    /** @var array<string, Closure(Authenticatable): mixed> */
    private array $sections = [];

    /** @param Closure(Authenticatable): mixed $collect must return only this account's records */
    public function section(string $name, Closure $collect): self
    {
        if ($name === self::ACCOUNT) {
            throw new InvalidArgumentException('laranail/authkit: the [account] export section is built in.');
        }

        $this->sections[$name] = $collect;

        return $this;
    }

    /** @return array<string, mixed> */
    public function for(Model&Authenticatable $user): array
    {
        $data = [self::ACCOUNT => array_diff_key($user->attributesToArray(), array_flip([...self::CREDENTIALS, $user->getAuthPasswordName()]))];

        foreach ($this->sections as $name => $collect) {
            $data[$name] = $collect($user);
        }

        return $data;
    }
}
