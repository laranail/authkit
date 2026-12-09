# Policy settings from the database

The lockout threshold, the API throttles, the session times and the password lengths can be
changed by an administrator at runtime, from a settings store, without a deploy.

## What can be changed

Each setting is read per request through `AuthKitSettingsInterface`. The config file's value is
used unless the store holds one for the same key, which is then clamped to the bounds below.

| Key | Bounds | Read by |
| --- | --- | --- |
| `lockout.max_attempts` | 1 to 100 | [Account lockout](account-lockout.md) |
| `sessions.idle_lock_minutes` | 1 to 10,080 | [Session lock](sessions.md) |
| `sessions.absolute_lifetime_minutes` | 1 to 525,600 | [Session lock](sessions.md) |
| `sessions.max_per_account` | 1 to 1,000 | [Session lock](sessions.md) |
| `passwords.min_length` | 15 to 64 | [Passwords](passwords.md) |
| `passwords.min_length_with_second_factor` | 8 to 64 | [Passwords](passwords.md) |
| `passwords.max_length` | 64 to 1,024 | [Passwords](passwords.md) |
| `passwords.check_breached` | true or false | [Passwords](passwords.md) |
| `throttles.<name>.max_attempts` | 1 to 10,000 | [API routes](api-routes.md), for a name the config lists |
| `throttles.<name>.decay_minutes` | 1 to 1,440 | [API routes](api-routes.md), for a name the config lists |

The bounds are NIST SP 800-63B-4's where it sets one: no more than 100 failed attempts before a
lock, at least 15 characters for a password that is the only factor and 8 beside a second, and at
least 64 characters accepted. A stored 500 is read as 100; a stored 8 for `passwords.min_length` is
read as 15. A value of the wrong type, such as `many`, is ignored and reported.

A stored value can tighten a setting, loosen it within its bounds, or turn on one the config leaves
off, such as an idle lock. It cannot turn one off: "nothing stored" means "use the config".

Everything else is config-only. Route prefixes, table names and which routes exist are decided once,
when the routes are built, and `two_factor.required` is one of those: it decides whether the
enrolment routes exist, so turning it on from a store while they are absent would refuse every
account route. `lockout.enabled`, `lockout.duration_minutes` and `passwords.policy` stay in the
config file too.

## Using laranail/settings

```bash
composer require laranail/settings
```

Set `AUTHKIT_SETTINGS_STORE=laranail-settings`. Values are then read from laranail/settings under
`settings.prefix`, `authkit` by default:

```php
use Simtabi\Laranail\Settings\Facades\Settings;

Settings::as($admin)->because('INC-204')->set('authkit.lockout.max_attempts', 20);
Settings::as($admin)->set('authkit.throttles.login.max_attempts', 5);
```

laranail/settings applies its own gates, audit trail and history to every write. On top of that,
authkit dispatches `PolicySettingChanged` with the key and scope, never the value, for every saved
or removed key it reads, so a change that weakens security reaches the application's audit log.

## Using your own table

Bind `SettingsStoreInterface`. It answers one key at a time and does no clamping; that stays in
authkit:

```php
use Simtabi\Laranail\AuthKit\Contracts\SettingsStoreInterface;

$this->app->bind(SettingsStoreInterface::class, fn () => new class implements SettingsStoreInterface
{
    public function find(string $key): mixed
    {
        return DB::table('security_settings')->where('key', $key)->value('value');
    }
});
```

Dispatch `PolicySettingChanged` from your own write path to keep the audit trail.

## When the store cannot be read

A store that throws, a laranail/settings that is chosen but not installed, or a database that is
down: each falls back to the config file and is reported through the exception handler, so an
outage shows in the logs rather than reading as "nothing stored". `php artisan
laranail::authkit.doctor` fails its `Settings store` check in the same cases. An unknown
`settings.store` name throws instead of falling back.

---

[← Docs index](../README.md#documentation)
