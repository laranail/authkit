# Passkeys

Passkeys use Fortify's native integration with `laravel/passkeys`. Auth Kit configures the feature and supplies a morph-aware model and trait; Fortify and `laravel/passkeys` perform WebAuthn ceremonies, validation, controllers, and responses.

An account whose user model implements `MustVerifyEmail` cannot register a passkey until its
address is verified: the `Passkey` model refuses to be created, and the API's options endpoint
answers `403` before the ceremony starts. See [pre-registered accounts](pre-registered-accounts.md).

## Model and migration

The authenticatable model must implement Fortify's `PasskeyUser` contract and use `PasskeyAuthenticatable`:

```php
use Laravel\Fortify\Contracts\PasskeyUser;
use Simtabi\Laranail\AuthKit\PasskeyAuthenticatable;

class User extends Authenticatable implements PasskeyUser
{
    use PasskeyAuthenticatable;
}
```

`php artisan migrate` creates the `passkeys` table. With `AUTHKIT_RUN_MIGRATIONS=false`, publish
Auth Kit's migration first:

```bash
php artisan vendor:publish --tag=laranail::authkit-passkey-migrations
php artisan migrate
```

Do not publish Fortify's passkey migration tag. Auth Kit owns the polymorphic `passkeys` table, allowing users, administrators, or other authenticatable models to own credentials.

## Two models over one row

An application may have two classes for one account, such as the Passport model
`laranail/authkit-oauth` recommends beside the Sanctum `User`. A passkey records the class that
registered it, and Auth Kit treats those classes as one account when each is the `model` of an
entry in `auth.providers` and they share a connection, table and primary key name. Listing,
renaming, removing, confirming, signing in, account deletion and account claiming then cover the
passkeys of both.

The same rule covers the account's Sanctum tokens and whether its address is proven
([pre-registered accounts](pre-registered-accounts.md)).

Anything else is a separate owner: the same id in another table or on another connection, and a
class over the same table that no provider names.

## Relying party and browser client

Configure the relying-party ID and exact allowed browser origins in `config/fortify.php`. They must agree with `APP_URL`, especially for a production HTTPS domain:

```php
'passkeys' => [
    'relying_party_id' => parse_url(config('app.url'), PHP_URL_HOST),
    'allowed_origins' => [config('app.url')],
    'user_handle_secret' => env('PASSKEYS_USER_HANDLE_SECRET', config('app.key')),
    'timeout' => 60000,
],
```

Auth Kit does not ship JavaScript. Install `@laravel/passkeys` and connect the browser client to the browser passkey endpoints mounted by `laranail/authkit-preset` under its configured prefix, which use the stateful guard and session. A core-only install mounts no Fortify root browser routes; an application serving its own browser surface mounts those endpoints explicitly. A client without a session -- a mobile app, a desktop app, another server's front end -- uses the token API below instead.

Keep `passkeys` in `laranail.authkit.fortify.features` to enable the passkey feature and its token API. When Fortify's browser routes are mounted explicitly, Fortify's `confirmPassword` option and `passkeys` limiter continue to govern management operations.

## Over the token API

With the API enabled, the same ceremonies run over a bearer token. A browser keeps a ceremony's
options in its session; a token client has none, so the server keeps them in the cache under a
random `ceremony_token`, which the client sends back with the credential. Each ceremony token is
spent by its first use, expires with the WebAuthn timeout plus thirty seconds, and a registration's
token is bound to the account that began it.

| Method and path | Protection | Body | Result |
| --- | --- | --- | --- |
| `POST /api/auth/passkeys/login/options` | guest, throttled | none | `data.options` for `navigator.credentials.get()`, and `data.ceremony_token` |
| `POST /api/auth/passkeys/login` | guest, throttled | `ceremony_token`, `credential` | `data.token` and `data.user` |
| `GET /api/auth/user/passkeys` | account routes | none | `data.passkeys`: `id`, `name`, `authenticator`, `last_used_at`, `created_at` |
| `POST /api/auth/user/passkeys/options` | account routes, fresh password confirmation | none | `data.options` for `navigator.credentials.create()`, and `data.ceremony_token` |
| `POST /api/auth/user/passkeys` | account routes, fresh password confirmation | `name`, `ceremony_token`, `credential` | `201`, `data.passkey` |
| `PATCH /api/auth/user/passkeys/{id}` | account routes | `name` | `data.passkey` |
| `DELETE /api/auth/user/passkeys/{id}` | account routes, fresh password confirmation | none | `204` |

`credential` is the `PublicKeyCredential` the platform returned, serialised as `@laravel/passkeys`
sends it (`id`, `rawId`, `type`, `response`), with binary fields in base64url. A credential that does
not verify answers `422` on `credential`; a spent or expired ceremony answers `422` on
`ceremony_token`, and the client starts again. Another account's passkey id answers `404`. "Fresh
password confirmation" is [`POST /api/auth/user/confirm-password`](api-routes.md#password-confirmation).

The sign-in options name no credential, so they cannot reveal whether an account has a passkey. A
passkey of another authenticatable model is refused, and so is a locked account, as every other way
of signing in refuses one.

**The token from a passkey sign-in carries `two-factor:verified`.** The options require user
verification, so the authenticator checked a PIN or biometric before it signed, on top of holding
the key. That makes a passkey a multi-factor cryptographic authenticator, which NIST SP 800-63B-4
accepts on its own at AAL2, and Fortify's session login skips the two-factor challenge for the same
reason. An application that wants a second factor after a passkey anyway can decorate the
`IssueTokenForUserInterface` binding.

Both ceremony limiters are named and budgeted under `throttles`: `laranail-authkit-passkey-login`
(10 a minute per address) and `laranail-authkit-passkey-management` (10 a minute per account). An
application that stores ceremonies somewhere other than the cache binds its own
`PasskeyCeremoniesInterface`; see [extending](extending.md).

---

[← Docs index](../README.md#documentation)
