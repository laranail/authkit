<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Models;

use Laravel\Sanctum\HasApiTokens;
use Illuminate\Notifications\Notifiable;
use Laravel\Fortify\Contracts\PasskeyUser;
use Simtabi\Laranail\AuthKit\PasskeyAuthenticatable;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Simtabi\Laranail\AuthKit\Database\Factories\UserFactory;

/**
 * The user an application builds on: `class User extends \Simtabi\Laranail\AuthKit\Models\User`.
 *
 * It carries what every authkit flow expects of the account (Sanctum tokens, passkeys, notifications,
 * a hashed password) and hides the two-factor secret and recovery codes from `toArray()` and JSON,
 * which the skeleton's model does not know to do. An application adds its own columns, relations and
 * traits in its subclass and keeps `App\Models\User` as the name everything else already refers to.
 *
 * `User::factory()` builds the subclass it is called on, not this class.
 */
class User extends Authenticatable implements PasskeyUser
{
    use HasApiTokens;

    /** @use HasFactory<UserFactory> */
    use HasFactory;

    use Notifiable;
    use PasskeyAuthenticatable;

    protected $fillable = [
        'name',
        'email',
        'password',
    ];

    protected $hidden = [
        'password',
        'remember_token',
        'two_factor_secret',
        'two_factor_recovery_codes',
    ];

    protected static function newFactory(): UserFactory
    {
        return UserFactory::new()->forModel(static::class);
    }

    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password'          => 'hashed',
        ];
    }
}
