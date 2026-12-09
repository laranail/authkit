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

    public static function newFactory(): OneTimeCodeFactory
    {
        return new OneTimeCodeFactory;
    }

    /**
     * The configured table, which Eloquent would otherwise infer as `one_time_codes`.
     *
     * Overridable so an application coming off laranail/otp can keep its populated table with
     * `'table' => 'otps'` instead of migrating the rows. Eloquent builds models with `new`, so
     * there is no constructor for the configuration repository to be injected into.
     */
    public function getTable(): string
    {
        // @facade-call-exempt: Eloquent constructs models directly; resolved per call, never retained.
        return (string) config(key: 'laranail.authkit.one_time_codes.table', default: 'authkit_one_time_codes');
    }

    /**
     * The configured connection. An explicitly set one still wins, so Eloquent's own hydration
     * path, which calls setConnection() on every model it builds, is unaffected.
     */
    public function getConnectionName(): ?string
    {
        // @facade-call-exempt: Eloquent constructs models directly; resolved per call, never retained.
        return $this->connection ?? config(key: 'laranail.authkit.one_time_codes.connection');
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
