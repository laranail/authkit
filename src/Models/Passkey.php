<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Models;

use Illuminate\Database\Eloquent\Model;
use Laravel\Passkeys\Passkey as BasePasskey;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Database\Eloquent\Relations\MorphTo;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;

class Passkey extends BasePasskey
{
    use SoftDeletes;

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

    /**
     * A passkey cannot belong to an account whose address is unproven.
     *
     * On the model, so it holds for every way one is stored: Fortify's browser routes, authkit's
     * API and anything an application adds. A passkey added before the address is proven came
     * from whoever registered it, who need not be the address's owner.
     */
    protected static function booted(): void
    {
        static::creating(static function (self $passkey): void {
            EmailVerification::assertVerified($passkey->passkeyable);
        });
    }
}
