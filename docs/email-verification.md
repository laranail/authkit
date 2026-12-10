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

---

[← Docs index](../README.md#documentation)
