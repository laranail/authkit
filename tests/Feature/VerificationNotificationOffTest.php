<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Notification;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Notifications\Messages\MailMessage;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Providers\AuthKitServiceProvider;

/**
 * `verification.notification` set to null leaves Laravel's own wording in place.
 *
 * Its own file, because the key is read once at boot: `config()->set()` in a test body runs after
 * `toMailUsing()` has already been decided, so the only way to exercise the other branch is to
 * boot with the other value.
 */
final class UnbrandedAccount extends User implements MustVerifyEmail
{
    use Illuminate\Auth\MustVerifyEmail;

    protected $table = 'users';
}

trait LeavesTheFrameworkWording
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.verification.notification', null);
        $app['config']->set('auth.providers.users.model', UnbrandedAccount::class);
    }
}

uses(LeavesTheFrameworkWording::class);

it('leaves the framework wording in place when no notification is configured', function (): void {
    $user = UnbrandedAccount::query()->findOrFail(User::factory()->create([
        'password'          => bcrypt(TestCredentials::password()),
        'email_verified_at' => null,
    ])->getKey());

    // The framework builds the signed URL from the application's `verification.verify` route.
    FortifyRoutes::mount();
    Notification::fake();
    $user->sendEmailVerificationNotification();

    Notification::assertSentTo($user, VerifyEmail::class, function (VerifyEmail $notification) use ($user): bool {
        $mail = $notification->toMail($user);

        // Laravel's own subject, and specifically not Auth Kit's.
        // Not the subject: Laravel's own is the same sentence as Auth Kit's, which the first
        // draft of this case compared and so could never fail. The intro line differs.
        return ! in_array(__('laranail/authkit::messages.email_confirmation_intro'), $mail->introLines, true)
            && str_contains((string) $mail->actionUrl, 'signature=');
    });
});

it('clears a callback an earlier boot installed', function (): void {
    // `VerifyEmail::$toMailCallback` is a process-wide static that nothing resets, so a worker or
    // an Octane process that booted once with a notification configured would keep rendering
    // through it after the setting changed. Proved by installing one and booting again.
    VerifyEmail::toMailUsing(static fn (object $notifiable, string $url): MailMessage => (new MailMessage)->subject('from an earlier boot')->line('stale wording'));

    $this->refreshApplication();
    FortifyRoutes::mount();

    // No database: the signed URL is built from the account's key and address.
    $user = new UnbrandedAccount(['email' => 'ama@example.test']);
    $user->id = 1;

    $mail = (new VerifyEmail)->toMail($user);

    expect($mail->subject)->not->toBe('from an earlier boot')
        ->and($mail->introLines)->not->toContain('stale wording');
});

it('refuses a configured class that cannot render the mail', function (): void {
    // At boot, naming the contract, rather than when somebody is waiting for the mail. The user
    // model stands in for any class that is not a verification mail.
    config()->set('laranail.authkit.verification.notification', User::class);

    expect(fn (): mixed => new AuthKitServiceProvider($this->app)->packageBooted())
        ->toThrow(InvalidArgumentException::class, 'VerificationMailInterface');
});
