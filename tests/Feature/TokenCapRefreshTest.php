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

    protected $casts = ['revoked' => 'bool', 'expires_at' => 'datetime'];

    public function refreshToken(): HasOne
    {
        return $this->hasOne(CappedRefreshToken::class, 'token_id');
    }
}

class CappedRefreshToken extends Model
{
    public $timestamps = false;

    protected $table = 'capped_refresh_tokens';

    protected $casts = ['revoked' => 'bool', 'expires_at' => 'datetime'];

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

/** Passport names its tokens with random hex, so the id says nothing about which came last. */
class CappedHexToken extends Model
{
    public $incrementing = false;

    protected $table = 'capped_hex_tokens';

    protected $keyType = 'string';
}

class CappedHexUser extends User
{
    protected $table = 'users';

    public function tokens(): HasMany
    {
        return $this->hasMany(CappedHexToken::class, 'user_id');
    }
}

it('never evicts the token just issued when tokens share a second and ids are not numbers', function (string $older, string $newest): void {
    Schema::create('capped_hex_tokens', function (Blueprint $table): void {
        $table->string('id')->primary();
        $table->unsignedBigInteger('user_id');
        $table->timestamps();
    });
    config()->set('laranail.authkit.sessions.max_per_account', 1);
    $user = CappedHexUser::query()->findOrFail(User::factory()->create()->getKey());
    $this->freezeSecond();

    DB::table('capped_hex_tokens')->insert(['id' => $older, 'user_id' => $user->getKey(), 'created_at' => now(), 'updated_at' => now()]);
    DB::table('capped_hex_tokens')->insert(['id' => $newest, 'user_id' => $user->getKey(), 'created_at' => now(), 'updated_at' => now()]);

    app(SessionStatesInterface::class)->enforceTokenCap($user);

    expect(DB::table('capped_hex_tokens')->where('id', $newest)->exists())->toBeTrue();

    // The next sign-in brings the account back within its cap.
    $this->travel(1)->seconds();
    DB::table('capped_hex_tokens')->insert(['id' => 'c0ffee', 'user_id' => $user->getKey(), 'created_at' => now(), 'updated_at' => now()]);
    app(SessionStatesInterface::class)->enforceTokenCap($user);

    expect(DB::table('capped_hex_tokens')->pluck('id')->all())->toBe(['c0ffee']);
})->with([
    'digits first on the older' => ['9f2a', 'ab01'],
    'digits first on the newer' => ['ab01', '9f2a'],
]);

it('does not count revoked or expired tokens against the cap', function (): void {
    Schema::create('capped_tokens', function (Blueprint $table): void {
        $table->id();
        $table->unsignedBigInteger('user_id');
        $table->boolean('revoked')->default(false);
        $table->timestamp('expires_at')->nullable();
        $table->timestamp('last_used_at')->nullable();
        $table->timestamps();
    });
    Schema::create('capped_refresh_tokens', function (Blueprint $table): void {
        $table->id();
        $table->unsignedBigInteger('token_id');
        $table->boolean('revoked')->default(false);
        $table->timestamp('expires_at')->nullable();
    });
    config()->set('laranail.authkit.sessions.max_per_account', 2);
    $user = CappedTokenUser::query()->findOrFail(User::factory()->create()->getKey());

    $add = static function (int $id, int $daysAgo, array $columns = [], ?array $refresh = null) use ($user): void {
        DB::table('capped_tokens')->insert([...['id' => $id, 'user_id' => $user->getKey(), 'created_at' => now()->subDays($daysAgo), 'updated_at' => now()], ...$columns]);

        if ($refresh !== null) {
            DB::table('capped_refresh_tokens')->insert(['token_id' => $id, ...$refresh]);
        }
    };

    $add(1, 9);                                                   // live, the oldest
    $add(2, 3, ['revoked' => true], ['revoked' => true]);         // logged out or refreshed away
    $add(3, 2, ['expires_at' => now()->subHour()]);               // expired, nothing to renew it
    $add(4, 1, ['expires_at' => now()->subHour()], ['revoked' => false, 'expires_at' => now()->subMinute()]);
    $add(5, 0);                                                   // just issued

    expect(app(SessionStatesInterface::class)->enforceTokenCap($user))->toBe(0)
        ->and(DB::table('capped_tokens')->count())->toBe(5);

    // An expired access token whose refresh token still works is a sign-in that is still held.
    $add(6, 5, ['expires_at' => now()->subHour()], ['revoked' => false, 'expires_at' => now()->addDay()]);

    expect(app(SessionStatesInterface::class)->enforceTokenCap($user))->toBe(1)
        ->and(DB::table('capped_tokens')->pluck('id')->all())->toBe([2, 3, 4, 5, 6]);
});

it('does not count a token past the global Sanctum expiration', function (): void {
    config()->set('sanctum.expiration', 60);
    config()->set('laranail.authkit.sessions.max_per_account', 2);
    $user = User::factory()->create();

    $live = $user->createToken('live')->accessToken;
    $expired = $user->createToken('expired')->accessToken;
    $live->forceFill(['created_at' => now()->subMinutes(30)])->save();
    $expired->forceFill(['created_at' => now()->subHours(2), 'last_used_at' => now()->subMinutes(10)])->save();
    $user->createToken('new');

    expect(app(SessionStatesInterface::class)->enforceTokenCap($user))->toBe(0)
        ->and($user->tokens()->count())->toBe(3);
});
