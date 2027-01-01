<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractRegisterController;

class AdditionalGuardAdmin extends Authenticatable
{
    protected $table = 'administrators';

    protected $guarded = [];
}

/** An application's own registration controller, mounted behind another guard. */
class AdditionalGuardRegisterController extends AbstractRegisterController {}

trait AdditionalGuardEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);
        $app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => AdditionalGuardAdmin::class]);
    }
}

uses(AdditionalGuardEnvironment::class);

it('does not sign a registrant in on a guard that holds another population', function (): void {
    Schema::create('administrators', function (Blueprint $table): void {
        $table->id();
        $table->string('name');
        $table->string('email');
        $table->string('password');
        $table->rememberToken();
        $table->timestamps();
    });
    // The administrator whose id the registrant's own would be. A sequence does not start over
    // between tests on a server database, so the next id is read rather than assumed to be 1.
    $probe = User::query()->create(['name' => 'Probe', 'email' => 'probe@example.com', 'password' => TestCredentials::password('probe')]);
    $next = $probe->getKey() + 1;
    $probe->delete();
    AdditionalGuardAdmin::query()->create(['id' => $next, 'name' => 'Root', 'email' => 'root@example.com', 'password' => TestCredentials::password('root')]);
    Route::middleware(['web', 'guest:admin'])->post('/admin/register', [AdditionalGuardRegisterController::class, 'store']);

    $password = TestCredentials::password();
    $this->post('/admin/register', [
        'name'                  => 'Mallory',
        'email'                 => 'mallory@example.com',
        'password'              => $password,
        'password_confirmation' => $password,
    ])->assertRedirect();

    expect(User::query()->where('email', 'mallory@example.com')->value('id'))->toBe($next);
    $this->assertGuest('admin');
});
