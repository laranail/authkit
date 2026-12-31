# Registration

Auth Kit is headless: it supplies actions and abstract controllers, while your application owns routes, views, and response behavior.

Use `CreateNewUser` for registration. It implements Fortify's `CreatesNewUsers` contract and validates a name, a unique email, and a password against the [password policy](passwords.md), confirmed by default; see [What the form asks for](#what-the-form-asks-for). It lowercases the stored email and applies the configured Turnstile rule when Turnstile is enabled. `CheckEmailExists` is available when a multi-step registration flow needs to check an address before creating an account; do not expose its result in a way that enables broad account enumeration.

Extend `AbstractRegisterController` to connect registration to an application route. Override `registered()` when the default JSON response does not fit the application.

## Registration behind another guard

Registration creates accounts of the application's own user model, and Auth Kit's core mounts no
routes for additional guards. A controller you mount behind a guard with another provider creates
the account but does not sign it in there. Mounts that take sign-ups of their own population come
from `laranail/authkit-preset`, which refuses them unless the mount's `registration` option is on.

## Who may register

Every path that creates an account asks `RegistrationPolicyInterface` first: the registration form
and `POST /register` ask with `RegistrationPath::Password`, and a first sign-in with an identity
provider (authkit-social-login) asks with `RegistrationPath::Provider`. One answer for both closes
the gap where registration was switched off and "Sign in with Google" still created accounts.

The default policy reads two settings:

| Setting | Default | Meaning |
| --- | --- | --- |
| `registration.enabled` | `true` | Whether a password registration may create an account. |
| `registration.providers` | `null` | Whether a provider sign-in may create one. Null follows `enabled`. |

So `enabled` false closes both; `enabled` false with `providers` true is "sign up with a provider
only"; and `providers` false lets a provider sign existing accounts in while creating none.

A refused password registration answers `403` with `registration_closed`, before the form is
validated, because nothing the person types will help. A refused provider sign-up fails the
callback like any other refused sign-in and writes no row, so the answer does not say that no
account holds the address. Fortify's `registration` feature still decides
whether the browser form is mounted at all; the policy decides whether a submission may create the
account.

Bind your own policy for an invitation list or an address allowlist. It receives the address being
registered when the path knows it:

```php
$this->app->bind(RegistrationPolicyInterface::class, InvitedOnly::class);
```

## What the form asks for

| Setting | Default | Meaning |
| --- | --- | --- |
| `registration.require_name` | `true` | Whether `name` is required. Without it the account is stored with an empty name, as a provider sign-up without a name is. |
| `registration.confirm_password` | `true` | Whether the password must be typed twice (`password_confirmation`). Without it a mistyped password is recovered with a password reset. |

Both apply to the registration form and to `POST /register`, because both validate with
`RegisterRequest::rulesFor()`. `AuthKit::registrationRequiresName()` and
`AuthKit::registrationConfirmsPassword()` tell a form which fields to show.

Show the password rules under the field. `AuthKit::passwordRequirements()` describes the policy the
password is validated against, from the same settings, so the text follows an administrator's
policy settings; see [passwords](passwords.md#showing-the-rules).

For session authentication and logout, see [login](login.md). Configure bot protection separately in [security](security.md).

---

[← Docs index](../README.md#documentation)
