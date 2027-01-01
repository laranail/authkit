<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\MassPrunable;
use Simtabi\Laranail\AuthKit\Enums\PolicySetting;
use Simtabi\Laranail\AuthKit\Support\GuardPolicy;

/**
 * The lock and lifetime state of one signed-in token or browser session. Written by
 * `Services\SessionStates`; this model exists so `model:prune` can keep the table small.
 */
class SessionState extends Model
{
    use MassPrunable;

    /** A row nobody has used for this long is pruned, unless it still holds a lock that matters. */
    private const int QUIET_MINUTES = 1440;

    public $timestamps = false;

    public $incrementing = false;

    protected $primaryKey = 'credential_key';

    protected $keyType = 'string';

    protected $guarded = [];

    public function getTable(): string
    {
        // @facade-call-exempt: Eloquent constructs models directly; resolved per call, never retained.
        return (string) config(key: 'laranail.authkit.sessions.table', default: 'authkit_session_states');
    }

    public function getConnectionName(): ?string
    {
        // @facade-call-exempt: Eloquent constructs models directly; resolved per call, never retained.
        return $this->connection ?? config(key: 'laranail.authkit.sessions.connection');
    }

    /**
     * Rows whose loss can no longer unlock anything.
     *
     * A credential seen again after its row is gone gets a new row whose idle time counts from
     * when it was issued or signed in, so a pruned row idle past `idle_lock_minutes` comes back
     * locked. That makes every quiet row safe to drop while an idle lock is set. Without one,
     * a lock made on request is all a row holds, so a locked row is kept. A row past the
     * absolute lifetime always goes: a new one would count from the same sign-in.
     *
     * @return Builder<static>
     */
    public function prunable(): Builder
    {
        $now = now()->getTimestamp();
        // @facade-call-exempt: Eloquent constructs models directly; resolved per call, never retained.
        $policy = app(GuardPolicy::class);

        // A row does not name its guard, so the most cautious of all the policies decides: a lock
        // is kept unless every guard has an idle lock, and age alone drops a row only when every
        // guard has a lifetime.
        $idles = $policy->everyMinutes(PolicySetting::SessionsIdleLockMinutes);
        $lifetimes = $policy->everyMinutes(PolicySetting::SessionsAbsoluteLifetimeMinutes);
        $idle = in_array(null, $idles, true) ? null : max($idles);
        $absolute = in_array(null, $lifetimes, true) ? null : max($lifetimes);
        $quiet = $now - max([self::QUIET_MINUTES, ...array_filter($idles)]) * 60;

        return static::query()
            ->where(static function (Builder $query) use ($idle, $quiet): void {
                $query->where('last_active_at', '<', $quiet);

                if ($idle === null) {
                    $query->whereNull('locked_at');
                }
            })
            ->when($absolute !== null, static fn (Builder $query) => $query->orWhere('started_at', '<', $now - (int) $absolute * 60));
    }
}
