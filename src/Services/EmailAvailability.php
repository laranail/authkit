<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Illuminate\Database\Eloquent\Model;
use Simtabi\Laranail\AuthKit\Contracts\EmailAvailabilityInterface;

final class EmailAvailability implements EmailAvailabilityInterface
{
    public function taken(Model $user, string $email): bool
    {
        $column = $user->getConnection()->getQueryGrammar()->wrap('email');

        return $user->newQueryWithoutScopes()
            ->whereRaw('LOWER(' . $column . ') = ?', [$email])
            ->where($user->getKeyName(), '!=', $user->getKey())
            ->exists();
    }
}
