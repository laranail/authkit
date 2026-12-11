# Email verification

Email verification is a Fortify feature enabled by including `email-verification` in `laranail.authkit.fortify.features`.

```php
'fortify' => [
    'features' => [
        'email-verification',
    ],
],
```

Auth Kit provides headless controller bases for the verification lifecycle:

- `AbstractEmailVerificationPromptController` displays or returns the verification prompt.
- `AbstractEmailVerificationNotificationController` sends a new verification notification.
- `AbstractVerifyEmailController` handles a signed verification link.

The application owns route registration, presentation, redirects, and mail configuration. The user model must implement Laravel's `MustVerifyEmail` contract for verification notifications and state changes to apply. Use Laravel's signed URL and `verified` middleware on the verification endpoint and routes that require a verified address. Profile email changes keep the current address and its verification state until the new address is proved; see [profile management](profile-management.md).

Social login has separate verified-email rules. See the [`laranail/authkit-social-login` guide](https://github.com/laranail/authkit-social-login/blob/main/docs/social-login.md) before enabling automatic social-account linking.

## Verify with a code

The signed link still arrives as before. A token client can also ask for a code, for a person who
reads the mail on another device or behind a link scanner that opens links before they do:

1. `POST /api/auth/email/verification-code` emails a code to the address being verified -- the
   account's `getEmailForVerification()`, never the attribute the two-factor email method reads,
   which an application may point elsewhere -- and answers `202` with a masked `destination_hint`.
2. `POST /api/auth/email/verify/code` with `code` marks the address verified and dispatches
   `Verified`, as the link does.

Both need the account signed in, so the person entering the code is its registrant and also reads
its mailbox. Verifying here marks the address and nothing more: unlike a password reset, it does
not [claim the account](pre-registered-accounts.md), because there is no one else to take it from.

The code is bound to this account and this step, and shares the link's send and verify throttles,
so offering both does not double the budget for guessing.

## When an address is proved

`Events\EmailConfirmed` carries the account's model class, its identifier and the moment of the
proof. It is relayed from the framework's own `Illuminate\Auth\Events\Verified`, so a listener
watches one event whether the reader used Fortify's endpoint or a controller calling
`EmailVerificationRequest::fulfill()`.

Writing the column is not one of those routes: `markEmailAsVerified()` only saves. An application
that proves an address that way dispatches `Verified` itself, and the relay carries it from
there.

There is no confirmation-code column behind it. `MustVerifyEmail` is the authority, as
[`Support\EmailVerification`](login.md#it-needs-mustverifyemail) explains, and the proof is the
framework's signed URL: bound to the account and to the address it was sent to, and expiring. A
random column compared with `where('confirmation_code', ...)` has none of those properties.

## Notifying the reader yourself

`Notifications\ConfirmEmail` is the wording Auth Kit gives the framework's verification mail. It
takes the signed URL in its constructor and builds no path of its own, as `VerifyEmailChange` does,
so it cannot send a link the application's own verification route will not accept.

It is applied through `verification.notification`:

```php
'verification' => [
    'notification' => Simtabi\Laranail\AuthKit\Notifications\ConfirmEmail::class,
],
```

Auth Kit reads that key once, at boot, and installs it with
`Illuminate\Auth\Notifications\VerifyEmail::toMailUsing()`. So every route that asks for a proof --
Fortify's resend endpoint, a refused sign-in under
[`login.require_verified_email`](login.md#requiring-a-proven-email-address), the traits below --
sends the same wording, and the URL inside it is still the framework's signed one.

- `null` leaves Laravel's own wording in place. It is cleared rather than skipped: that callback is
  a process-wide static that nothing resets, so a queue worker or an Octane process that booted
  once with a notification configured would otherwise keep rendering through it.
- A class of your own must implement `Contracts\VerificationMailInterface`, which declares the two
  things this package does to it: construct it with the signed URL, and ask it for
  `toMail($notifiable)`. One that does not is refused at boot, rather than at the moment somebody
  is waiting for the mail. It need not be a notification — nothing here sends it through the
  notification channel, and `ConfirmEmail` extends `Notification` only so an application can send
  it directly.

This key replaces one named `notification` that pointed at a notification from
`beyondcode/laravel-email-confirmation` and was read by nothing.

## Controllers an application wrote itself

Auth Kit's own login, registration and password-reset paths already refuse an unproven address
where asked to — see [requiring a proven email address](login.md#requiring-a-proven-email-address).
A controller the application wrote itself, or scaffolding from an older Laravel, can get the same
three behaviours from the traits in `Simtabi\Laranail\AuthKit\Traits`:

| Trait | What it adds to the host controller |
| --- | --- |
| `AuthenticatesUsers` | `attemptLogin()` refuses a sign-in while the address is unproven, after the password proves out, and sends a fresh link while refusing. |
| `RegistersUsers` | `sendConfirmationToUser()`, `confirm(EmailVerificationRequest)`, and the three `redirectAfter…Path()` helpers. |
| `SendsPasswordResetEmails` | `sendResetLinkEmail()` sends a verification link instead of a reset link while the address is unproven, and answers identically either way. |

Each declares what the host must provide — `guard()`, `credentials()`, `broker()`, the two reset
responses — as abstract methods, so a host whose signatures differ fails at compile time rather
than at the first sign-in. None of them composes a framework trait:
`Illuminate\Foundation\Auth\AuthenticatesUsers` and its two neighbours shipped with `laravel/ui`
and are not in Laravel 13, so a trait built on one does not load at all.

Two deliberate differences from the older scaffolding they replace:

- **A refused reset answers exactly as a sent one does.** A different message or status would tell
  an unauthenticated caller which addresses are registered but unverified.
- **Nothing is remembered between requests.** The refusal sends the link itself, so there is no
  session key holding an account id and no guest resend endpoint to protect. Rate-limit the host's
  own routes, as Auth Kit rate-limits its own.

---

[← Docs index](../README.md#documentation)
