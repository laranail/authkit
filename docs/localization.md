# Localization

English messages ship with `laranail/authkit`. Laravel uses the application locale and fallback
locale; publishing is optional unless you want to change messages or add another language.

The code flows add `one_time_code_subject`, `_intro`, `_expiry`, `_outro`, `_no_channel`,
`_no_destination`, `_transport_failed`, `_not_allowed`, `one_time_code_too_many`, `two_factor_method_unavailable`
and `two_factor_method_sends_no_code`. The first four are the notification's own lines.

## Publish the language files

```bash
php artisan vendor:publish --tag=laranail::authkit-translations
```

A check contributed by your own application adds its own key: a reason key `odd_hour` is resolved
as `laranail/authkit::messages.login_risk_reason_odd_hour`, so add that line alongside the shipped
`login_risk_*` messages. See [suspicious login detection](suspicious-login.md).

Edit `lang/vendor/laranail/authkit/en/messages.php`. To add a locale, create a matching file such
as `lang/vendor/laranail/authkit/fr/messages.php`, preserving the keys and placeholders.
Partial overrides fall back to the shipped messages.

```php
__('laranail/authkit::messages.invalid_credentials');
```

Keep placeholder names intact and escape translated output for its HTML or JavaScript context.
See [Configuration](configuration.md) for the package config namespace; it differs from the
translation namespace.

---

[← Docs index](../README.md#documentation)
