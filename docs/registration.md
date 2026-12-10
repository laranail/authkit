# Registration

Auth Kit is headless: it supplies actions and abstract controllers, while your application owns routes, views, and response behavior.

Use `CreateNewUser` for registration. It implements Fortify's `CreatesNewUsers` contract and validates a required name, a unique email, and a confirmed password using Laravel's default password rules. It lowercases the stored email and applies the configured Turnstile rule when Turnstile is enabled. `CheckEmailExists` is available when a multi-step registration flow needs to check an address before creating an account; do not expose its result in a way that enables broad account enumeration.

Extend `AbstractRegisterController` to connect registration to an application route. Override `registered()` when the default JSON response does not fit the application.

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
callback as `registration_closed` and writes no row. Fortify's `registration` feature still decides
whether the browser form is mounted at all; the policy decides whether a submission may create the
account.

Bind your own policy for an invitation list or an address allowlist. It receives the address being
registered when the path knows it:

```php
$this->app->bind(RegistrationPolicyInterface::class, InvitedOnly::class);
```

For session authentication and logout, see [login](login.md). Configure bot protection separately in [security](security.md).

---

[← Docs index](../README.md#documentation)
