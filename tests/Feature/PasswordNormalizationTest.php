<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Illuminate\Contracts\Console\Kernel;
use Simtabi\Laranail\AuthKit\Actions\CreateNewUser;
use Simtabi\Laranail\AuthKit\Events\PasswordUpdated;
use Symfony\Component\Console\Output\BufferedOutput;
use Simtabi\Laranail\AuthKit\Actions\ResetUserPassword;
use Simtabi\Laranail\AuthKit\Actions\UpdateUserPassword;
use Simtabi\Laranail\AuthKit\Services\PasswordNormalizer;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Http\Requests\UpdatePasswordRequest;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;

/**
 * `passwords.normalize_unicode`: NFKC before hashing and checking, off by default.
 *
 * The two spellings are built from escapes so their bytes are explicit: U+00E9 is "e with acute"
 * as one code point; "e" followed by U+0301 COMBINING ACUTE ACCENT is the same letter in two.
 * NFKC turns the second into the first, so they are one password only while the option is on.
 */
trait PasswordNormalizationEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.api.enabled', true);
        $app['config']->set('session.driver', 'database');
    }
}

uses(PasswordNormalizationEnvironment::class);

function composedPassword(): string
{
    return sprintf("%s\u{00E9}", TestCredentials::password());
}

function decomposedPassword(): string
{
    return sprintf("%se\u{0301}", TestCredentials::password());
}

function normalizeUnicode(bool $on): void
{
    config()->set('laranail.authkit.passwords.normalize_unicode', $on);
}

beforeEach(function (): void {
    // Without this the tests below could pass by comparing a string with itself.
    expect(decomposedPassword())->not->toBe(composedPassword())
        ->and(Normalizer::normalize(decomposedPassword(), Normalizer::FORM_KC))->toBe(composedPassword());
});

it('is off by default, and then changes nothing', function (): void {
    expect(config('laranail.authkit.passwords.normalize_unicode'))->toBeFalse();

    $normalizer = app(PasswordNormalizerInterface::class);

    expect($normalizer->enabled())->toBeFalse()
        ->and($normalizer->normalize(decomposedPassword()))->toBe(decomposedPassword())
        // The rule list is exactly the one shipped before the option existed.
        ->and(UpdatePasswordRequest::rulesFor('web', $normalizer, app('auth'))['current_password'])->toBe(['required', 'string', 'current_password:web'])
        ->and(UpdatePasswordRequest::rulesFor('web')['current_password'])->toBe(['required', 'string', 'current_password:web']);
});

it('normalises to NFKC, so compatibility forms fold too, and leaves bytes that are not UTF-8 alone', function (): void {
    normalizeUnicode(true);
    $normalizer = app(PasswordNormalizerInterface::class);

    // U+FF21 FULLWIDTH LATIN CAPITAL LETTER A: NFC keeps it, NFKC folds it to "A".
    expect($normalizer->normalize(sprintf("%s\u{FF21}", TestCredentials::password())))->toBe(sprintf('%sA', TestCredentials::password()))
        ->and($normalizer->normalize(decomposedPassword()))->toBe(composedPassword())
        ->and($normalizer->normalize(sprintf("%s\xFF", TestCredentials::password())))->toBe(sprintf("%s\xFF", TestCredentials::password()));
});

it('signs in with the other spelling only when on', function (bool $on, int $status): void {
    normalizeUnicode($on);
    $user = User::factory()->create(['password' => Hash::make(composedPassword())]);

    $this->postJson('api/auth/login', ['email' => $user->email, 'password' => decomposedPassword()])->assertStatus($status);
})->with([
    'on'  => [true, 200],
    'off' => [false, 422],
]);

it('hashes every password it sets from the normalised form only when on', function (bool $on, string $how): void {
    normalizeUnicode($on);
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password('old'))]);
    $this->actingAs($user);

    $input = ['password' => decomposedPassword(), 'password_confirmation' => decomposedPassword()];

    if ($how === 'register') {
        $user = app(CreateNewUser::class)->create([...$input, 'name' => 'Ama Mensah', 'email' => 'ama.mensah@example.com']);
    } elseif ($how === 'reset') {
        app(ResetUserPassword::class)->reset($user, $input);
    } else {
        app(UpdateUserPassword::class)->update($user, [...$input, 'current_password' => TestCredentials::password('old')]);
    }

    $hash = $user->fresh()->password;

    expect(Hash::check(composedPassword(), $hash))->toBe($on)
        ->and(Hash::check(decomposedPassword(), $hash))->toBe(! $on);
})->with([
    'on'  => [true],
    'off' => [false],
])->with(['reset', 'update', 'register']);

it('moves a hash written before the option onto the normalised form at the next sign-in, quietly', function (): void {
    $user = User::factory()->create(['password' => Hash::make(decomposedPassword())]);
    $user->createToken('laptop');
    DB::table('sessions')->insert([
        'id'         => 'other-browser', 'user_id' => $user->getKey(), 'ip_address' => '10.0.0.1',
        'user_agent' => 'Other/1.0', 'payload' => '', 'last_activity' => time(),
    ]);
    normalizeUnicode(true);
    Event::fake([PasswordUpdated::class]);

    $this->postJson('api/auth/login', ['email' => $user->email, 'password' => decomposedPassword()])->assertOk();

    $hash = $user->fresh()->password;

    expect(Hash::check(composedPassword(), $hash))->toBeTrue()
        ->and(Hash::check(decomposedPassword(), $hash))->toBeFalse()
        // The password did not change, so nothing a change ends has ended.
        ->and(DB::table('sessions')->where('id', 'other-browser')->exists())->toBeTrue()
        ->and($user->tokens()->where('name', 'laptop')->exists())->toBeTrue();
    Event::assertNotDispatched(PasswordUpdated::class);

    // And the password as the account typed it still signs in, now through the normalised hash.
    $this->postJson('api/auth/login', ['email' => $user->email, 'password' => decomposedPassword()])->assertOk();
});

it('leaves a stored hash byte for byte alone when off', function (): void {
    $user = User::factory()->create(['password' => Hash::make(decomposedPassword())]);
    $before = $user->password;

    $this->postJson('api/auth/login', ['email' => $user->email, 'password' => decomposedPassword()])->assertOk();

    expect($user->fresh()->password)->toBe($before);
});

it('moves a legacy hash through Fortify\'s own sign-in too', function (): void {
    FortifyRoutes::mount();
    $user = User::factory()->create(['password' => Hash::make(decomposedPassword())]);
    normalizeUnicode(true);

    $this->post('/login', ['email' => $user->email, 'password' => decomposedPassword()]);

    $this->assertAuthenticatedAs($user);
    expect(Hash::check(composedPassword(), $user->fresh()->password))->toBeTrue();
});

it('signs in through Fortify with the other spelling only when on', function (bool $on): void {
    FortifyRoutes::mount();
    normalizeUnicode($on);
    $user = User::factory()->create(['password' => Hash::make(composedPassword())]);

    $this->post('/login', ['email' => $user->email, 'password' => decomposedPassword()]);

    $on ? $this->assertAuthenticatedAs($user) : $this->assertGuest();
})->with(['on' => [true], 'off' => [false]]);

it('confirms a browser password in either spelling only when on', function (bool $on): void {
    FortifyRoutes::mount();
    normalizeUnicode($on);
    $user = User::factory()->create(['password' => Hash::make(composedPassword())]);

    $this->actingAs($user)->post('/user/confirm-password', ['password' => decomposedPassword()]);

    expect(session()->has('auth.password_confirmed_at'))->toBe($on);
})->with(['on' => [true], 'off' => [false]]);

it('accepts the current password and a token confirmation in either spelling only when on', function (bool $on): void {
    normalizeUnicode($on);
    $user = User::factory()->create(['password' => Hash::make(composedPassword())]);
    $token = $user->createToken('phone')->plainTextToken;

    $this->withToken($token)->postJson('api/auth/user/confirm-password', ['password' => decomposedPassword()])
        ->assertStatus($on ? 200 : 422);

    $this->withToken($token)->putJson('api/auth/user/password', [
        'current_password'      => decomposedPassword(),
        'password'              => TestCredentials::password('replacement'),
        'password_confirmation' => TestCredentials::password('replacement'),
    ])->assertStatus($on ? 200 : 422);
})->with(['on' => [true], 'off' => [false]]);

it('fails loudly when on without the intl extension, and never when off', function (): void {
    $normalizer = new PasswordNormalizer(app('config'), app('hash'), intlLoaded: false);

    expect($normalizer->normalize(decomposedPassword()))->toBe(decomposedPassword());

    normalizeUnicode(true);
    expect(fn () => $normalizer->normalize(decomposedPassword()))->toThrow(RuntimeException::class, 'intl extension is not loaded');

    // A sign-in refuses rather than quietly checking an unnormalised password.
    $this->app->instance(PasswordNormalizerInterface::class, $normalizer);
    $user = User::factory()->create(['password' => Hash::make(composedPassword())]);
    $this->postJson('api/auth/login', ['email' => $user->email, 'password' => composedPassword()])->assertServerError();
});

it('has the doctor report a missing intl extension only when the option is on', function (): void {
    $this->app->instance(PasswordNormalizerInterface::class, new PasswordNormalizer(app('config'), app('hash'), intlLoaded: false));

    $this->artisan('laranail::authkit.doctor')->assertExitCode(0);

    normalizeUnicode(true);

    // Read the whole output: the label and the problem share one table row, and before Laravel
    // 13.46 each expectsOutputToContain() claimed a written line for itself, so the second
    // substring of a row was never found and the prefer-lowest leg failed.
    $output = new BufferedOutput;

    expect($this->app->make(Kernel::class)->call('laranail::authkit.doctor', [], $output))->toBe(1)
        ->and($output->fetch())->toContain('Unicode normalisation')->toContain('intl extension is not loaded');
});
