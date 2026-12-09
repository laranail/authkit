# Upgrading

Breaking changes, and what to do about them. Versions not listed here need no action.

## Coming from `laranail/otp`

`laranail/otp` is withdrawn, and its code store ships here. There is **no** compatibility package
and no forwarding alias: the bare `Otp` facade and the `otp` container key are not recreated,
because either hands back the collision a vendor-scoped name exists to prevent.

| `laranail/otp` | `laranail/authkit` |
|---|---|
| `Simtabi\Laranail\Otp\Services\OtpService` | `Simtabi\Laranail\AuthKit\Services\OneTimeCodes` |
| `Simtabi\Laranail\Otp\Models\Otp` | `Simtabi\Laranail\AuthKit\Models\OneTimeCode` |
| `Simtabi\Laranail\Otp\Facades\Otp` | none — inject or resolve `OneTimeCodes` |
| `app('laranail.otp')`, `app('otp')` | `app(OneTimeCodes::class)` |
| `getOtpValidationRules()` | `validationRules()` |
| `config('laranail.otp.length')` | `config('laranail.authkit.one_time_codes.length')` |
| `config('laranail.otp.validity')` | `config('laranail.authkit.one_time_codes.validity_minutes')` |
| `config('laranail.otp.characters')` | `config('laranail.authkit.one_time_codes.characters')` |
| `config('laranail.otp.max_attempts')` | `config('laranail.authkit.one_time_codes.max_attempts')` |
| `OTP_LENGTH`, `OTP_VALIDITY`, `OTP_CHARACTERS`, `OTP_MAX_ATTEMPTS` | `AUTHKIT_ONE_TIME_CODES_LENGTH`, `…_VALIDITY_MINUTES`, `…_CHARACTERS`, `…_MAX_ATTEMPTS` |
| the `otps` table | `authkit_one_time_codes`, or set `one_time_codes.table` to `otps` |

`generate()` and `validate()` are unchanged in signature and behaviour, and a stored hash computed
by `laranail/otp` still validates here: the HMAC inputs and the `app.key` keying are identical. So
an application with a populated `otps` table migrates by setting

```php
'one_time_codes' => ['table' => 'otps'],
```

in its published `config/laranail/authkit.php`, and does not move the rows. Do not publish the
one-time-code migration in that case — the table already exists.

Two behaviour differences to know about:

- **Settings are read per call, not captured once.** `laranail/otp` resolved all five values when
  the singleton was first built, so a setting changed afterwards had no effect. A test or an
  application that relied on changing one and re-resolving the service no longer needs to.
- **Invalid settings are reported later.** The checks moved onto the service with the settings, so
  a non-positive length or an empty character set raises `InvalidArgumentException` from the first
  call that needs it rather than at construction.

## Explicit service dependencies

Actions, HTTP controllers and Turnstile rules now receive their service contracts through
constructors so package guard checks can catch hidden dependencies. Laravel resolves these
automatically; application code should use `app(TheAction::class)` or inject the action's contract.
If you manually construct a class or override its constructor, supply its declared dependencies
and forward inherited ones to the parent. Use `app(TurnstileRule::class)` in manually built rule
arrays. Existing execution methods, result types and static support methods are unchanged.

## Social login moved to `laranail/authkit-social-login`

Social login is no longer part of this package. Fifteen classes, the `socials` migration, the factory
and the `social` config block now live in
[`laranail/authkit-social-login`](https://github.com/laranail/authkit-social-login).

**Most of the mechanical part is a codemod:**

```bash
composer require laranail/authkit-social-login
vendor/bin/rector process app/ --config vendor/laranail/authkit/rector-migrate-social.php
```

Add `tests/` and anything else that names these classes.

### 1. Require the new package

`laranail/*` resolves through git, not Packagist, so the `repositories` entry is required as well as
the `require`:

```json
"repositories": [
    { "type": "vcs", "url": "https://github.com/laranail/authkit-social-login.git" }
],
"require": {
    "laranail/authkit-social-login": "^0.1"
}
```

### 2. The config key moved

`laranail.authkit.social.*` → `laranail.authkit-social-login.*`, in `config/laranail/authkit-social-login.php`. The bare `authkit-social-login` key is a deprecated fallback; migrate published configuration to the namespaced path.

```bash
php artisan vendor:publish --tag=laranail::authkit-social-login-config
```

**Your `.env` does not change.** `AUTHKIT_GOOGLE_CLIENT_ID` and every other provider variable keep
their names — only the config key moved. The one new variable is `AUTHKIT_SOCIAL_ENABLED`, which
defaults to `true` so an upgrade does not silently disable social login.

If you published `config/laranail/authkit.php`, delete its `social` block; nothing reads it now.

### 3. The migration publish tag now comes from the new package

`laranail::authkit-social-login-migrations` is published by `laranail/authkit-social-login` rather
than by the core. **The migration filename is unchanged**, so an
application that already ran it will not run it again.

### 4. Class names

Every moved class gains a `Social\` segment. The codemod above rewrites all fifteen:

| Before | After |
|---|---|
| `Simtabi\Laranail\AuthKit\Actions\SocialRedirectAction` | `Simtabi\Laranail\AuthKit\Social\Actions\SocialRedirectAction` |
| `Simtabi\Laranail\AuthKit\Enums\SocialProvider` | `Simtabi\Laranail\AuthKit\Social\Enums\SocialProvider` |
| `Simtabi\Laranail\AuthKit\Models\Social` | `Simtabi\Laranail\AuthKit\Social\Models\Social` |
| `Simtabi\Laranail\AuthKit\Http\Controllers\AbstractSocialRedirectController` | `Simtabi\Laranail\AuthKit\Social\Http\Controllers\AbstractSocialRedirectController` |
| …and the rest, under `Actions\`, `Contracts\`, `Services\`, `Support\` | |

### 5. If you extended the abstract social controllers

They now extend `AbstractAuthController` **through an explicit import** rather than same-namespace
resolution. Your subclasses need no change, but if you copied one, add:

```php
use Simtabi\Laranail\AuthKit\Http\Controllers\AbstractAuthController;
```

Without it PHP looks for `…\Social\Http\Controllers\AbstractAuthController`, which does not exist —
and the file parses cleanly, so the failure only appears when the class is loaded.

### 6. Dependencies you may now be missing

`laravel/socialite`, `socialiteproviders/manager` and `laranail/enumerator` are no longer required by
this package. If your application used them directly, require them yourself — installing
`laranail/authkit-social-login` also brings all three back transitively.
