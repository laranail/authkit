<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Auth\Events\Verified;
use Illuminate\Support\Facades\Event;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Support\Facades\Notification;
use Illuminate\Auth\Passwords\PasswordBroker;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Events\EmailConfirmed;
use Simtabi\Laranail\AuthKit\Traits\AuthenticatesUsers;
use Simtabi\Laranail\AuthKit\Notifications\ConfirmEmail;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Traits\SendsPasswordResetEmails;

/**
 * The confirmation classes, in Auth Kit's own namespace.
 *
 * The traits here are for a controller an application wrote itself, so the cases drive a host
 * controller of exactly that shape rather than Auth Kit's own routes.
 */
final class VerifyingAccount extends User implements MustVerifyEmail
{
    use Illuminate\Auth\MustVerifyEmail;

    protected $table = 'users';
}

final class HostLoginController
{
    use AuthenticatesUsers;

    public function __construct(private StatefulGuard $guard, private array $credentials) {}

    public function attempt(Request $request): bool
    {
        return $this->attemptLogin($request);
    }

    protected function guard(): StatefulGuard
    {
        return $this->guard;
    }

    protected function credentials(Request $request): array
    {
        return $this->credentials;
    }
}

final class HostResetController
{
    use SendsPasswordResetEmails;

    public array $responses = [];

    public function __construct(private Illuminate\Contracts\Auth\PasswordBroker $broker) {}

    protected function broker(): Illuminate\Contracts\Auth\PasswordBroker
    {
        return $this->broker;
    }

    protected function sendResetLinkResponse(Request $request, string $response): mixed
    {
        $this->responses[] = ['sent', $response];

        return 'sent';
    }

    protected function sendResetLinkFailedResponse(Request $request, string $response): mixed
    {
        $this->responses[] = ['failed', $response];

        return 'failed';
    }
}

beforeEach(function (): void {
    config()->set('auth.providers.users.model', VerifyingAccount::class);
    $this->password = TestCredentials::password();

    // The factory builds its own model, `Workbench\App\Models\User`, whatever class calls it, so
    // the row is re-read as the verifying class. Asserting on the factory's instance would compare
    // notifications against a class the guard never loaded.
    $this->user = VerifyingAccount::query()->findOrFail(User::factory()->create([
        'password'          => bcrypt($this->password),
        'email_verified_at' => null,
    ])->getKey());
});

it('relays the framework proof as its own event', function (): void {
    Event::fake([EmailConfirmed::class]);

    event(new Verified($this->user));

    Event::assertDispatched(EmailConfirmed::class, function (EmailConfirmed $event): bool {
        // Neither the address nor the model instance is in the payload.
        $payload = json_encode(get_object_vars($event), JSON_THROW_ON_ERROR);

        return $event->userType === VerifyingAccount::class
            && $event->userId === (string) $this->user->getKey()
            && $event->confirmedAt !== ''
            && ! str_contains($payload, (string) $this->user->email);
    });
});

it('stays silent when an address is marked verified without the framework event', function (): void {
    // Measured, against the first draft of this file, which asserted the opposite: writing the
    // column does NOT raise Verified. `Illuminate\Auth\MustVerifyEmail::markEmailAsVerified()`
    // only saves, and `EmailVerificationRequest::fulfill()` is what dispatches. So an application
    // that proves an address by writing the column dispatches `Verified` itself, and the relay is
    // deliberately keyed to that event rather than to one route.
    Event::fake([EmailConfirmed::class]);

    $this->user->markEmailAsVerified();

    Event::assertNotDispatched(EmailConfirmed::class);
});

it('sends the confirmation mail with the url it was given', function (): void {
    Notification::fake();

    $this->user->notify(new ConfirmEmail('https://example.test/verify/signed'));

    Notification::assertSentTo($this->user, ConfirmEmail::class, function (ConfirmEmail $notification): bool {
        $mail = $notification->toMail($this->user);

        return $notification->url === 'https://example.test/verify/signed'
            && $mail->actionUrl === 'https://example.test/verify/signed';
    });
});

it('renders the framework verification mail through the configured notification', function (): void {
    // The config key's one reader. Default: Auth Kit's own wording, applied with toMailUsing(), so
    // the URL in the mail is still the framework's signed one. The framework builds that URL from
    // the application's `verification.verify` route; mounting Fortify's routes supplies one here.
    FortifyRoutes::mount();
    expect(config('laranail.authkit.verification.notification'))->toBe(ConfirmEmail::class);

    Notification::fake();
    $this->user->sendEmailVerificationNotification();

    Notification::assertSentTo($this->user, VerifyEmail::class, function (VerifyEmail $notification): bool {
        $mail = $notification->toMail($this->user);

        // The intro line, not the subject: Laravel's own subject is the same sentence, so a
        // subject comparison would pass with the framework's wording too.
        return $mail->introLines[0] === __('laranail/authkit::messages.email_confirmation_intro')
            && str_contains((string) $mail->actionUrl, 'verify')
            && str_contains((string) $mail->actionUrl, 'signature=');
    });
});

it('refuses a host sign-in while the address is unproven, and sends a link', function (): void {
    Notification::fake();
    $controller = new HostLoginController(auth()->guard('web'), ['email' => $this->user->email, 'password' => $this->password]);

    expect(fn () => $controller->attempt(Request::create('/login', 'POST')))
        ->toThrow(ValidationException::class);

    expect(auth()->guard('web')->check())->toBeFalse();
    Notification::assertSentTo($this->user, VerifyEmail::class);
});

it('lets a host sign-in through once the address is proven', function (): void {
    // The control: every case above would pass on a trait that refuses everything.
    $this->user->markEmailAsVerified();
    $controller = new HostLoginController(auth()->guard('web'), ['email' => $this->user->email, 'password' => $this->password]);

    expect($controller->attempt(Request::create('/login', 'POST')))->toBeTrue();
    expect(auth()->guard('web')->check())->toBeTrue();
});

it('refuses a host sign-in with the wrong password before asking about the address', function (): void {
    Notification::fake();
    $controller = new HostLoginController(auth()->guard('web'), ['email' => $this->user->email, 'password' => TestCredentials::password('other')]);

    // False, not a refusal naming the address: a message sent before the password proves out would
    // say which addresses are registered and unverified, and would make the mailbox receive mail.
    expect($controller->attempt(Request::create('/login', 'POST')))->toBeFalse();
    Notification::assertNothingSent();
});

it('sends a verification link instead of a reset link while the address is unproven', function (): void {
    Notification::fake();
    $controller = new HostResetController(app('auth.password')->broker());

    $response = $controller->sendResetLinkEmail(Request::create('/password/email', 'POST', ['email' => $this->user->email]));

    expect($response)->toBe('sent');
    expect($controller->responses)->toBe([['sent', PasswordBroker::RESET_LINK_SENT]]);
    Notification::assertSentTo($this->user, VerifyEmail::class);
    Notification::assertNotSentTo($this->user, Illuminate\Auth\Notifications\ResetPassword::class);
});

it('sends the reset link once the address is proven', function (): void {
    Notification::fake();
    $this->user->markEmailAsVerified();
    $controller = new HostResetController(app('auth.password')->broker());

    expect($controller->sendResetLinkEmail(Request::create('/password/email', 'POST', ['email' => $this->user->email])))->toBe('sent');

    Notification::assertSentTo($this->user, Illuminate\Auth\Notifications\ResetPassword::class);
    Notification::assertNotSentTo($this->user, VerifyEmail::class);
});

it('answers a refused reset exactly as it answers a sent one', function (): void {
    // The property the refusal needs: a caller cannot tell an unverified address from one that
    // was sent a link. It does not extend to an unknown address -- the broker answers
    // INVALID_USER for that on its own, which is the framework's behaviour and not this trait's
    // to paper over. Measured here rather than assumed: an earlier draft of this case asserted
    // the unknown address matched too, and it does not.
    Notification::fake();
    $controller = new HostResetController(app('auth.password')->broker());

    $unverified = $controller->sendResetLinkEmail(Request::create('/password/email', 'POST', ['email' => $this->user->email]));
    $this->user->markEmailAsVerified();
    $sent = $controller->sendResetLinkEmail(Request::create('/password/email', 'POST', ['email' => $this->user->email]));

    expect($unverified)->toBe($sent)->toBe('sent');
    expect(array_column($controller->responses, 0))->toBe(['sent', 'sent']);
});
