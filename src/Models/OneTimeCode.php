<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Prunable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Simtabi\Laranail\AuthKit\Database\Factories\OneTimeCodeFactory;

/**
 * One issued code. `token` holds a keyed hash, never the code the user was sent.
 */
#[Hidden(['token'])]
class OneTimeCode extends Model
{
    /** @use HasFactory<OneTimeCodeFactory> */
    use HasFactory;

    use Prunable;

    protected $guarded = [];

    protected $table = 'authkit_one_time_codes';

    public static function newFactory(): OneTimeCodeFactory
    {
        return new OneTimeCodeFactory;
    }

    /**
     * @param Builder<self> $builder
     *
     * @return Builder<self>
     */
    public function scopeActive(Builder $builder): Builder
    {
        return $builder->where(column: 'expires_at', operator: '>=', value: now());
    }

    /**
     * @return Builder<static>
     */
    public function prunable(): Builder
    {
        return static::query()->where(column: 'expires_at', operator: '<', value: now());
    }

    public function invalidate(): void
    {
        $this->delete();
    }

    protected function casts(): array
    {
        return [
            'attempts'   => 'integer',
            'expires_at' => 'immutable_datetime',
        ];
    }
}
