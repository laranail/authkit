<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;

/** Shaped like Passport's `Token`: a model with a refresh token of its own. */
class CappedToken extends Model
{
    protected $table = 'capped_tokens';

    public function refreshToken(): HasOne
    {
        return $this->hasOne(CappedRefreshToken::class, 'token_id');
    }
}

class CappedRefreshToken extends Model
{
    public $timestamps = false;

    protected $table = 'capped_refresh_tokens';

    public function revoke(): bool
    {
        return $this->forceFill(['revoked' => true])->save();
    }
}

class CappedTokenUser extends User
{
    protected $table = 'users';

    public function tokens(): HasMany
    {
        return $this->hasMany(CappedToken::class, 'user_id');
    }
}

it('revokes the refresh token of a token the cap evicts', function (): void {
    Schema::create('capped_tokens', function (Blueprint $table): void {
        $table->id();
        $table->unsignedBigInteger('user_id');
        $table->timestamp('last_used_at')->nullable();
        $table->timestamps();
    });
    Schema::create('capped_refresh_tokens', function (Blueprint $table): void {
        $table->id();
        $table->unsignedBigInteger('token_id');
        $table->boolean('revoked')->default(false);
    });
    config()->set('laranail.authkit.sessions.max_per_account', 1);

    $user = CappedTokenUser::query()->findOrFail(User::factory()->create()->getKey());

    foreach ([1 => now()->subDay(), 2 => now()] as $id => $issued) {
        DB::table('capped_tokens')->insert(['id' => $id, 'user_id' => $user->getKey(), 'created_at' => $issued, 'updated_at' => $issued]);
        DB::table('capped_refresh_tokens')->insert(['token_id' => $id, 'revoked' => false]);
    }

    expect(app(SessionStatesInterface::class)->enforceTokenCap($user))->toBe(1)
        ->and((bool) DB::table('capped_refresh_tokens')->where('token_id', 1)->value('revoked'))->toBeTrue()
        ->and((bool) DB::table('capped_refresh_tokens')->where('token_id', 2)->value('revoked'))->toBeFalse();
});
