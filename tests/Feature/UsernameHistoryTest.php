<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Events\UsernameChanged;
use Simtabi\Laranail\AuthKit\Services\UsernameHistory;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\UsernameHistoryInterface;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserProfileInformation;

/**
 * `usernames.history`, built the way password history is: a rule, a remember, a timeline, a forget.
 *
 * The handles are kept in clear, which is the one deliberate difference from password history and
 * the reason the reserve window can exist at all: the question is about a handle, not an account.
 *
 * `username_set_at` comes from the publish-only username migration, which the suite runs here the
 * way `ChosenPasswordTest` runs the password-change one.
 */
function usernameMigration(): object
{
    return require dirname(__DIR__, 2) . '/database/migrations/username-change/2026_12_11_000400_add_username_columns_to_users_table.php';
}

function usernames(): UsernameHistoryInterface
{
    return app(UsernameHistoryInterface::class);
}

function changeProfile(User $user, array $input): void
{
    app(UpdateUserProfileInformation::class)->update($user->fresh(), [
        'name'  => $user->name,
        'email' => $user->email,
    ] + $input);
}

beforeEach(function (): void {
    // The suite's own harness rebuilds the schema on the first database touch, so this comes first.
    expect(Schema::hasTable('users'))->toBeTrue();

    $this->user = User::factory()->create(['username' => 'ama', 'password' => bcrypt(TestCredentials::password())]);
    $this->other = User::factory()->create(['username' => 'kofi', 'password' => bcrypt(TestCredentials::password())]);
});

it('is bound to the authkit service', function (): void {
    expect(usernames())->toBeInstanceOf(UsernameHistory::class);
});

it('keeps nothing and refuses nothing while history is off', function (): void {
    // The control. Every case below would pass just as well on a package that always reserves.
    expect(config('laranail.authkit.usernames.history'))->toBeFalse();

    changeProfile($this->user, ['username' => 'ama2']);

    expect(usernames()->rule($this->user))->toBeNull();
    expect(usernames()->changedAt($this->user))->toBeNull();
    expect(usernames()->heldByAnother('ama', $this->other))->toBeFalse();
    expect(DB::table('authkit_username_history')->count())->toBe(0);

    // And the change itself still happened: history is a record, not a gate.
    expect($this->user->fresh()->username)->toBe('ama2');
});

it('remembers a released handle and reserves it against another account', function (): void {
    config()->set('laranail.authkit.usernames.history', true);

    changeProfile($this->user, ['username' => 'ama2']);

    expect(DB::table('authkit_username_history')->where('username', 'ama')->count())->toBe(1);
    expect(usernames()->heldByAnother('ama', $this->other))->toBeTrue();

    // The reserve refuses it through validation, where the reader sees it.
    expect(fn () => changeProfile($this->other, ['username' => 'ama']))
        ->toThrow(ValidationException::class);

    expect($this->other->fresh()->username)->toBe('kofi');
});

it('lets an account take its own old handle back', function (): void {
    // Taking your own name back is not impersonation, and refusing it would be the surprise.
    config()->set('laranail.authkit.usernames.history', true);

    changeProfile($this->user, ['username' => 'ama2']);

    expect(usernames()->heldByAnother('ama', $this->user->fresh()))->toBeFalse();

    changeProfile($this->user, ['username' => 'ama']);

    expect($this->user->fresh()->username)->toBe('ama');
});

it('reserves nothing once the window has passed', function (): void {
    config()->set('laranail.authkit.usernames.history', true);
    config()->set('laranail.authkit.usernames.reserve_days', 30);

    changeProfile($this->user, ['username' => 'ama2']);

    expect(usernames()->heldByAnother('ama', $this->other))->toBeTrue();

    $this->travel(31)->days();

    expect(usernames()->heldByAnother('ama', $this->other))->toBeFalse();
    changeProfile($this->other, ['username' => 'ama']);
    expect($this->other->fresh()->username)->toBe('ama');
});

it('reserves nothing at all when the window is zero', function (): void {
    config()->set('laranail.authkit.usernames.history', true);
    config()->set('laranail.authkit.usernames.reserve_days', 0);

    changeProfile($this->user, ['username' => 'ama2']);

    // Still recorded -- the timeline is independent of the window -- and not reserved.
    expect(usernames()->changedAt($this->user->fresh()))->toHaveCount(1);
    expect(usernames()->heldByAnother('ama', $this->other))->toBeFalse();
});

it('reads the same handle whatever its case', function (): void {
    config()->set('laranail.authkit.usernames.history', true);

    changeProfile($this->user, ['username' => 'AMA2']);

    expect($this->user->fresh()->username)->toBe('ama2');
    expect(usernames()->heldByAnother('AMA', $this->other))->toBeTrue();
});

it('reports the timeline, newest first, and never the handles', function (): void {
    config()->set('laranail.authkit.usernames.history', true);

    changeProfile($this->user, ['username' => 'ama2']);
    $this->travel(1)->days();
    changeProfile($this->user, ['username' => 'ama3']);

    $changes = usernames()->changedAt($this->user->fresh());

    expect($changes)->toHaveCount(2);
    expect($changes[0]->greaterThan($changes[1]))->toBeTrue();
});

it('refuses a change made sooner than the cooldown allows', function (): void {
    usernameMigration()->up();
    config()->set('laranail.authkit.usernames.change_every_days', 7);

    changeProfile($this->user, ['username' => 'ama2']);
    expect($this->user->fresh()->username_set_at)->not->toBeNull();

    expect(fn () => changeProfile($this->user, ['username' => 'ama3']))->toThrow(ValidationException::class);
    expect($this->user->fresh()->username)->toBe('ama2');

    $this->travel(8)->days();

    changeProfile($this->user, ['username' => 'ama3']);
    expect($this->user->fresh()->username)->toBe('ama3');
});

it('permits every change while the username column has no set-at beside it', function (): void {
    // The publish-only migration has not been run: the cooldown cannot tell an account that never
    // changed its handle from one whose change nobody recorded, so it permits.
    expect(Schema::hasColumn('users', 'username_set_at'))->toBeFalse();
    config()->set('laranail.authkit.usernames.change_every_days', 7);

    changeProfile($this->user, ['username' => 'ama2']);
    changeProfile($this->user, ['username' => 'ama3']);

    expect($this->user->fresh()->username)->toBe('ama3');
    expect(usernames()->changeAllowedAt($this->user->fresh()))->toBeNull();
});

it('leaves a profile update that changes no username alone', function (): void {
    config()->set('laranail.authkit.usernames.history', true);
    Event::fake([UsernameChanged::class]);

    changeProfile($this->user, []);

    expect(DB::table('authkit_username_history')->count())->toBe(0);
    Event::assertNotDispatched(UsernameChanged::class);
});

it('dispatches the change without the handles', function (): void {
    config()->set('laranail.authkit.usernames.history', true);
    Event::fake([UsernameChanged::class]);

    changeProfile($this->user, ['username' => 'ama2']);

    Event::assertDispatched(UsernameChanged::class, function (UsernameChanged $event): bool {
        // Neither handle is in the payload: a listener that logged them would rebuild, in the
        // application's log, the record this feature keeps in one bounded place.
        $payload = json_encode(get_object_vars($event), JSON_THROW_ON_ERROR);

        return $event->userId === (string) $this->user->getKey()
            && ! str_contains($payload, 'ama2')
            && $event->changedAt !== '';
    });
});

it('forgets an account history whether or not history is on', function (): void {
    config()->set('laranail.authkit.usernames.history', true);
    changeProfile($this->user, ['username' => 'ama2']);
    expect(DB::table('authkit_username_history')->count())->toBe(1);

    config()->set('laranail.authkit.usernames.history', false);
    usernames()->forget($this->user->fresh());

    expect(DB::table('authkit_username_history')->count())->toBe(0);
});

it('reports a missing table with the command that creates it', function (): void {
    config()->set('laranail.authkit.usernames.history', true);
    config()->set('laranail.authkit.usernames.table', 'authkit_username_history_absent');

    expect(fn () => usernames()->remember($this->user, 'ama'))
        ->toThrow(RuntimeException::class, 'authkit_username_history_absent');
});

it('answers the status endpoint with the handle, the cooldown and the timeline', function (): void {
    usernameMigration()->up();
    config()->set('laranail.authkit.usernames.history', true);
    config()->set('laranail.authkit.usernames.change_every_days', 7);
    config()->set('laranail.authkit.api.enabled', true);

    changeProfile($this->user, ['username' => 'ama2']);

    $response = $this->actingAs($this->user->fresh(), 'sanctum')->getJson('api/auth/user/username');

    $response->assertOk()
        ->assertJsonPath('data.username.current', 'ama2')
        ->assertHeader('Cache-Control', 'no-store, private');

    expect($response->json('data.username.changes'))->toHaveCount(1);
    expect($response->json('data.username.change_allowed_at'))->toBeString();

    // The earlier handles are not in the response: the window is enforced on the way in.
    expect($response->getContent())->not->toContain('"ama"');
});
