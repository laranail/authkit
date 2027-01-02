<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;

trait AuthorizeForGuardEnvironment
{
    protected function defineEnvironment($app): void
    {
        // Without this the base TestCase's own environment never runs, and app.key in
        // particular is left empty — which would make the keyed digests unkeyed.
        parent::defineEnvironment($app);
        // A second session guard over the same provider, which is the shape that makes the
        // default-guard resolution in `can:` ambiguous.
        $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
    }
}

uses(AuthorizeForGuardEnvironment::class);

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => TestCredentials::password()]);
    Gate::define('manage', fn ($user): bool => true);
});

function guarded(string $parameters, string $uri = '/guarded'): void
{
    Route::get($uri, fn (): string => 'reached')
        ->middleware(['web', AuthKitServiceProvider::AUTHORIZE_MIDDLEWARE . ':' . $parameters]);
}

it('refuses a request whose named guard holds no user, however another guard is signed in', function (): void {
    guarded('admin,manage');

    // Signed in on `web` only. `web` becomes the default guard, which is exactly the situation
    // in which a default-guard ability check answers about the wrong person.
    $this->actingAs($this->user, 'web');

    $this->getJson('/guarded')->assertStatus(401);
});

it('is the gap it exists for: the framework can middleware admits the very same request', function (): void {
    // The contrast, run against the same gate, user and route stack. Laravel's `can:` asks the
    // Gate, the Gate reads the default guard, and `web` is signed in — so it allows a request
    // that was never authenticated on `admin` at all. This is not a defect in `can:`; it is the
    // documented behaviour, and the reason naming the guard has to be possible.
    Route::get('/framework', fn (): string => 'reached')->middleware(['web', 'can:manage']);

    $this->actingAs($this->user, 'web');

    $this->getJson('/framework')->assertOk()->assertSee('reached');
});

it('admits a request whose named guard holds a user with the ability', function (): void {
    guarded('admin,manage');

    $this->actingAs($this->user, 'admin');

    $this->getJson('/guarded')->assertOk()->assertSee('reached');
});

it('forbids a request whose named guard holds a user without the ability', function (): void {
    Gate::define('manage', fn ($user): bool => false);
    guarded('admin,manage');

    $this->actingAs($this->user, 'admin');

    $this->getJson('/guarded')->assertStatus(403);
});

it('hands a bound route model to the ability', function (): void {
    $subject = User::factory()->create(['password' => TestCredentials::password()]);
    Gate::define('touch', fn ($user, ?User $model): bool => $model !== null && $model->getKey() === $subject->getKey());

    // The type hint is what makes implicit binding fire: Laravel resolves {user} to a model
    // from the action's own signature. Without it SubstituteBindings leaves the raw key.
    Route::get('/things/{user}', fn (User $user): string => 'reached')
        ->middleware([
            'web',
            // Implicit binding is what turns {user} into a model; without it the ability
            // would receive the raw key and this test would prove nothing about binding.
            SubstituteBindings::class,
            AuthKitServiceProvider::AUTHORIZE_MIDDLEWARE . ':admin,touch,user',
        ]);

    $this->actingAs($this->user, 'admin');

    $this->getJson('/things/' . $subject->getKey())->assertOk();
    // The negative half: a different bound model fails the same ability, so the assertion above
    // is the model arriving rather than the ability ignoring its argument.
    $this->getJson('/things/' . $this->user->getKey())->assertStatus(403);
});

it('passes a fully-qualified class name through for an ability that takes no instance', function (): void {
    Gate::define('create-user', fn ($user, string $class): bool => $class === User::class);

    guarded('admin,create-user,' . User::class, '/creating');

    $this->actingAs($this->user, 'admin');

    $this->getJson('/creating')->assertOk();
});
