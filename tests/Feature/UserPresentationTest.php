<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use PragmaRX\Google2FA\Google2FA;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\UserPresenterInterface;
use Simtabi\Laranail\AuthKit\Contracts\TwoFactorAuthenticationInterface;

/**
 * The workbench model hides only `password` and `remember_token`, the way most applications'
 * models do, so these tests see exactly what an application that never listed Fortify's two-factor
 * columns in `$hidden` would send.
 */
function assertPresentsNoCredentials(array $user, string $email): void
{
    expect($user)->toHaveKey('email', $email);

    // Named here rather than read from `UserPresenter::CREDENTIAL_ATTRIBUTES`: a guard that loops
    // over the list it guards stays green when an entry is dropped from that list.
    foreach (['password', 'remember_token', 'two_factor_secret', 'two_factor_recovery_codes'] as $attribute) {
        expect($user)->not->toHaveKey($attribute);
    }
}

function enrolTotp(User $user): array
{
    config()->set('laranail.authkit.two_factor.enabled', true);
    $twoFactor = app(TwoFactorAuthenticationInterface::class);
    $setup = $twoFactor->beginTotp($user);
    $codes = $twoFactor->confirm($user, (new Google2FA)->getCurrentOtp($setup['secret']));
    cache()->flush();

    return $codes;
}

beforeEach(function (): void {
    $this->password = TestCredentials::password();
    $this->user = User::factory()->create(['password' => bcrypt($this->password)]);
});

it('sends no stored credential after a completed two-factor challenge', function (): void {
    $codes = enrolTotp($this->user);

    // The model does carry them: without this the test would pass against a column that is empty.
    expect($this->user->fresh()->toArray())->toHaveKeys(['two_factor_secret', 'two_factor_recovery_codes']);

    $login = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password])->assertStatus(202);
    $challenge = $this->postJson('api/auth/two-factor/challenge', [
        'challenge_token' => $login->json('data.challenge_token'),
        'code'            => $codes[0],
    ])->assertOk();

    assertPresentsNoCredentials($challenge->json('data.user'), $this->user->email);
});

it('sends no stored credential on login or registration', function (): void {
    $login = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password])->assertOk();
    assertPresentsNoCredentials($login->json('data.user'), $this->user->email);

    $register = $this->postJson('api/auth/register', [
        'name'                  => 'Ama Mensah',
        'email'                 => 'ama.mensah@example.com',
        'password'              => $password = TestCredentials::password('fresh'),
        'password_confirmation' => $password,
    ])->assertCreated();
    assertPresentsNoCredentials($register->json('data.user'), 'ama.mensah@example.com');
});

it('lets an application replace the shape every response uses', function (): void {
    app()->bind(UserPresenterInterface::class, static fn (): UserPresenterInterface => new class implements UserPresenterInterface
    {
        public function present(Authenticatable $user): array
        {
            return ['handle' => 'custom'];
        }
    });

    $login = $this->postJson('api/auth/login', ['email' => $this->user->email, 'password' => $this->password])->assertOk();

    expect($login->json('data.user'))->toBe(['handle' => 'custom']);
});

it('sends every endpoint\'s user through the presenter', function (): void {
    $files = array_filter(
        iterator_to_array(new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src/Http'))),
        static fn (SplFileInfo $file): bool => $file->getExtension() === 'php',
    );
    expect(count($files))->toBeGreaterThanOrEqual(30);

    $raw = [];

    foreach ($files as $file) {
        foreach (file($file->getPathname()) as $number => $line) {
            // A model placed straight into a response is serialised with only its own `$hidden`.
            if (preg_match('/[\'"]user[\'"]\s*=>\s*\$/', $line) === 1 && preg_match('/presentUser\(|->present\(/', $line) !== 1) {
                $raw[] = $file->getFilename() . ':' . ($number + 1) . ' ' . trim($line);
            }
        }
    }

    expect($raw)->toBe([]);
});
