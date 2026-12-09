<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Models;

use Illuminate\Database\Eloquent\Model;
use Laravel\Passkeys\Passkey as BasePasskey;
use Illuminate\Database\Eloquent\Relations\MorphTo;

class Passkey extends BasePasskey
{
    /** @return MorphTo<Model, $this> */
    public function user(): MorphTo
    {
        return $this->morphTo(
            name: 'user',
            type: 'passkeyable_type',
            id: 'passkeyable_id',
        );
    }

    /** @return MorphTo<Model, $this> */
    public function passkeyable(): MorphTo
    {
        return $this->morphTo(
            name: 'passkeyable',
            type: 'passkeyable_type',
            id: 'passkeyable_id',
        );
    }

    public function getUserIdAttribute(): mixed
    {
        return $this->getAttribute('passkeyable_id');
    }
}
