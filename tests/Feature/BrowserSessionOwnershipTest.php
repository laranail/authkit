<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Simtabi\Laranail\AuthKit\Support\SessionOwner;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\ListBrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\LogoutOtherBrowserSessionsInterface;

/**
 * A second authenticatable model with its own table and the same primary key value as the users in
 * the `users` table. Its population must not see or touch the first model's browser sessions.
 */
class BrowserSessionOtherModel extends User
{
    protected $table = 'deletion_test_users';
}

function configureSecondBrowserPopulation(): void
{
    config([
        'auth.providers.admins' => ['driver' => 'eloquent', 'model' => BrowserSessionOtherModel::class],
        'auth.guards.admin'     => ['driver' => 'session', 'provider' => 'admins'],
    ]);
}

/** @return array{0: User, 1: BrowserSessionOtherModel} */
function browserPopulationPair(): array
{
    $user = User::factory()->create();

    $other = new BrowserSessionOtherModel;
    $other->forceFill([
        'id'       => $user->getKey(),
        'name'     => 'Second Population',
        'email'    => 'second-population-' . $user->getKey() . '@example.test',
        'password' => TestCredentials::password('population'),
    ])->save();

    expect($other->getKey())->toBe($user->getKey());

    return [$user, $other];
}

function browserPayloadForGuard(string $guard, int|string $identifier): string
{
    return base64_encode(serialize([
        'login_' . $guard . '_' . sha1(Illuminate\Auth\SessionGuard::class) => $identifier,
    ]));
}

function seedOwnedBrowser(
    string $id,
    User $owner,
    string $payload = '',
    string $agent = 'Browser/1.0',
    ?int $lastActivity = null,
): void {
    DB::table('sessions')->insert([
        'id'            => $id,
        'user_id'       => $owner->getKey(),
        'ip_address'    => '10.0.0.1',
        'user_agent'    => $agent,
        'payload'       => $payload,
        'last_activity' => $lastActivity ?? now()->getTimestamp(),
    ]);
}

beforeEach(function (): void {
    config(['session.driver' => 'database']);
    configureSecondBrowserPopulation();
});

it('lists only sessions from the same authenticatable population at the same id', function (): void {
    [$user, $other] = browserPopulationPair();

    seedOwnedBrowser('user-laptop', $user, browserPayloadForGuard('web', $user->getKey()), 'User/1.0');
    seedOwnedBrowser('other-laptop', $other, browserPayloadForGuard('admin', $other->getKey()), 'Other/1.0');

    expect(app(ListBrowserSessionsInterface::class)->execute($user)->pluck('id')->all())
        ->toBe(['user-laptop'])
        ->and(app(ListBrowserSessionsInterface::class)->execute($other)->pluck('id')->all())
        ->toBe(['other-laptop']);
});

it('signs out other browsers only for the matching population', function (): void {
    [$user, $other] = browserPopulationPair();

    seedOwnedBrowser('user-current', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('user-other', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('other-current', $other, browserPayloadForGuard('admin', $other->getKey()));

    $ended = app(LogoutOtherBrowserSessionsInterface::class)->execute($user, 'user-current');

    expect($ended)->toBe(1)
        ->and(DB::table('sessions')->where('id', 'user-current')->exists())->toBeTrue()
        ->and(DB::table('sessions')->where('id', 'user-other')->exists())->toBeFalse()
        ->and(DB::table('sessions')->where('id', 'other-current')->exists())->toBeTrue();
});

it('deletes chosen sessions only from the matching population', function (): void {
    [$user, $other] = browserPopulationPair();

    seedOwnedBrowser('user-phone', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('other-phone', $other, browserPayloadForGuard('admin', $other->getKey()));

    $sessions = app(BrowserSessionsInterface::class);
    $otherHandle = $sessions->forUser($other)->first()->handle;

    expect($sessions->deleteFor($user, [$otherHandle]))->toBe(0)
        ->and(DB::table('sessions')->where('id', 'other-phone')->exists())->toBeTrue();

    $userHandle = $sessions->forUser($user)->first()->handle;

    expect($sessions->deleteFor($user, [$userHandle]))->toBe(1)
        ->and(DB::table('sessions')->where('id', 'user-phone')->exists())->toBeFalse()
        ->and(DB::table('sessions')->where('id', 'other-phone')->exists())->toBeTrue();
});

it('caps browser sessions only within the matching population', function (): void {
    config(['laranail.authkit.sessions.max_per_account' => 2]);
    [$user, $other] = browserPopulationPair();

    $now = now()->getTimestamp();
    seedOwnedBrowser('user-new', $user, browserPayloadForGuard('web', $user->getKey()), lastActivity: $now);
    seedOwnedBrowser('user-old', $user, browserPayloadForGuard('web', $user->getKey()), lastActivity: $now - 100);
    seedOwnedBrowser('other-old', $other, browserPayloadForGuard('admin', $other->getKey()), lastActivity: $now - 500);

    $ended = app(SessionStatesInterface::class)->enforceBrowserSessionCap($user);

    expect($ended)->toBe(1)
        ->and(DB::table('sessions')->where('id', 'user-new')->exists())->toBeTrue()
        ->and(DB::table('sessions')->where('id', 'user-old')->exists())->toBeFalse()
        ->and(DB::table('sessions')->where('id', 'other-old')->exists())->toBeTrue();
});

it('cleans up only the matching population when a password is changed', function (): void {
    $old = TestCredentials::password('old');
    $new = TestCredentials::password('new');
    $user = User::factory()->create(['password' => Hash::make($old)]);
    $other = new BrowserSessionOtherModel;
    $other->forceFill([
        'id'       => $user->getKey(),
        'name'     => 'Second Population',
        'email'    => 'second-password-' . $user->getKey() . '@example.test',
        'password' => Hash::make($old),
    ])->save();

    seedOwnedBrowser('user-browser', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('other-browser', $other, browserPayloadForGuard('admin', $other->getKey()));

    $this->actingAs($user);

    app(UpdateUserPassword::class)->update($user, [
        'current_password'      => $old,
        'password'              => $new,
        'password_confirmation' => $new,
    ]);

    expect(DB::table('sessions')->where('id', 'user-browser')->exists())->toBeFalse()
        ->and(DB::table('sessions')->where('id', 'other-browser')->exists())->toBeTrue();
});

it('cleans up only the matching population when a password is reset', function (): void {
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password('old'))]);
    $other = new BrowserSessionOtherModel;
    $other->forceFill([
        'id'       => $user->getKey(),
        'name'     => 'Second Population',
        'email'    => 'second-reset-' . $user->getKey() . '@example.test',
        'password' => Hash::make(TestCredentials::password('old')),
    ])->save();

    seedOwnedBrowser('user-browser', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('other-browser', $other, browserPayloadForGuard('admin', $other->getKey()));

    app(ResetUserPassword::class)->reset($user, [
        'password'              => TestCredentials::password('new'),
        'password_confirmation' => TestCredentials::password('new'),
    ]);

    expect(DB::table('sessions')->where('id', 'user-browser')->exists())->toBeFalse()
        ->and(DB::table('sessions')->where('id', 'other-browser')->exists())->toBeTrue();
});

it('uses the owner metadata stamped at sign-in before inferring from a login key', function (): void {
    [$user, $other] = browserPopulationPair();

    $session = app('session')->driver();
    $request = Request::create('/login', 'POST');
    $request->setLaravelSession($session);
    app(SessionOwner::class)->remember($request, $other, 'admin');

    seedOwnedBrowser('stamped-other', $other, base64_encode(serialize($session->all())));

    expect(app(ListBrowserSessionsInterface::class)->execute($user))->toBeEmpty()
        ->and(app(ListBrowserSessionsInterface::class)->execute($other)->pluck('id')->all())->toBe(['stamped-other']);
});

it('stamps the owner metadata when the Login event fires', function (): void {
    [$user, $other] = browserPopulationPair();

    $session = app('session')->driver();
    $request = Request::create('/login', 'POST');
    $request->setLaravelSession($session);
    app()->instance(Request::class, $request);

    event(new Illuminate\Auth\Events\Login('admin', $other, false));

    $stamp = $session->get(SessionOwner::SESSION_KEY);

    expect($stamp)->toBeArray()
        ->and($stamp['key'])->toBe(app(Simtabi\Laranail\AuthKit\Support\AccountKey::class)->for($other, 'admin'))
        ->and($stamp['guard'])->toBe('admin')
        ->and($stamp['key'])->not->toBe(app(Simtabi\Laranail\AuthKit\Support\AccountKey::class)->for($user, 'web'));
});

it('keeps its primary listing and deletion working with a second population configured', function (): void {
    [$user, $other] = browserPopulationPair();

    seedOwnedBrowser('user-current', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('user-other', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('other-browser', $other, browserPayloadForGuard('admin', $other->getKey()));

    expect(app(ListBrowserSessionsInterface::class)->execute($user)->pluck('id')->sort()->values()->all())
        ->toBe(['user-current', 'user-other'])
        ->and(app(LogoutOtherBrowserSessionsInterface::class)->execute($user, 'user-current'))->toBe(1)
        ->and(DB::table('sessions')->where('id', 'other-browser')->exists())->toBeTrue();
});

it('touches no session rows through any operation on a non-database driver', function (): void {
    [$user, $other] = browserPopulationPair();
    seedOwnedBrowser('user-browser', $user, browserPayloadForGuard('web', $user->getKey()));
    seedOwnedBrowser('other-browser', $other, browserPayloadForGuard('admin', $other->getKey()));

    config(['session.driver' => 'file']);
    $sessions = app(BrowserSessionsInterface::class);
    $handle = hash_hmac('sha256', 'authkit.session.v1|user-browser', (string) config('app.key'));

    expect($sessions->isSupported())->toBeFalse()
        ->and($sessions->forUser($user))->toBeEmpty()
        ->and($sessions->deleteOthersFor($user))->toBe(0)
        ->and($sessions->deleteFor($user, [$handle]))->toBe(0)
        ->and($sessions->deleteOldestFor($user, 0))->toBe(0)
        ->and(DB::table('sessions')->count())->toBe(2);
});

it('leaves another population signed in with the same id alone on a password change', function (): void {
    [$user, $other] = browserPopulationPair();
    $current = TestCredentials::password('current');
    $replacement = TestCredentials::password('replacement');
    $user->forceFill(['password' => Hash::make($current)])->save();

    $this->actingAs($other, 'admin');
    $this->actingAs($user, 'web');

    app(UpdateUserPassword::class)->update($user, [
        'current_password'      => $current,
        'password'              => $replacement,
        'password_confirmation' => $replacement,
    ]);

    expect(auth('admin')->user())->toBeInstanceOf(BrowserSessionOtherModel::class);
});

it('lists a browser signed into two populations for both of them', function (): void {
    [$user, $other] = browserPopulationPair();

    $payload = unserialize(base64_decode(browserPayloadForGuard('web', $user->getKey())));
    // The later sign-in, on the other guard, is the one the stamp names.
    $payload[SessionOwner::SESSION_KEY] = [
        'key'   => app(Simtabi\Laranail\AuthKit\Support\AccountKey::class)->for($other, 'admin'),
        'guard' => 'admin',
    ];
    seedOwnedBrowser('both', $user, base64_encode(serialize($payload)));

    expect(app(ListBrowserSessionsInterface::class)->execute($user)->pluck('id')->all())->toBe(['both'])
        ->and(app(ListBrowserSessionsInterface::class)->execute($other)->pluck('id')->all())->toBe(['both']);
});
