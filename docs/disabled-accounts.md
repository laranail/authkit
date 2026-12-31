# Disabled accounts

An account the application has disabled cannot sign in by any first factor, and the tokens and
sessions it already holds stop working. Nothing is revoked, so enabling the account again restores
them.

## Turn it on

Name a column on your user model that holds a value only while the account is disabled:

```php
// config/laranail/authkit.php, or the AUTHKIT_ACCOUNTS_DISABLED_ATTRIBUTE environment variable
'accounts' => [
    'disabled_attribute' => 'disabled_at',
],
```

A `disabled_at` timestamp or a boolean `is_disabled` both work: an account whose value is neither
null nor `false` is disabled. The application owns the column and its migration; this package does
not own the users table. With no attribute named, the default, every account may sign in, as before.

For anything richer -- a suspension that ends on a date, a status read from another service --
bind your own `AccountStatusInterface`:

```php
$this->app->bind(AccountStatusInterface::class, SuspensionAwareStatus::class);
```

## Where it is asked

The check sits where a credential is minted, not at each way of proving who someone is, so a first
factor added later cannot route around it:

| Where | Covers | A disabled account gets |
| --- | --- | --- |
| `IssueTokenForUserInterface` | every token the API issues: password, emailed code, passkey, two-factor challenge, registration, authkit-social-login's token callback | `403` with `account_unavailable` |
| `LoginUserInterface` | every browser sign-in that goes through it, including authkit-social-login's | `403` |
| Fortify's sign-in step | Fortify's own browser form when its routes are explicitly mounted | the form, with `account_unavailable` on the identifier field, still signed out |
| `laranail-authkit-active` middleware | tokens and sessions issued before the account was disabled | `403` with `account_unavailable` |

The answer is given only after the credential has been proven, so it tells nobody without the
password, the code or the passkey that the account exists. A person who signs in correctly and is
refused learns why, rather than resetting a password that was never wrong.

## Existing tokens and sessions

Every authenticated route the API registers carries `laranail-authkit-active`, except sign-out and
the session lock: a disabled account can still end its own session. Add the middleware to your own
routes after authentication:

```php
Route::middleware(['auth:sanctum', 'laranail-authkit-active'])->group(/* ... */);
```

The refusal is per request and reversible. To end access for good, revoke the account's tokens and
sessions yourself when you disable it.

---

[← Docs index](../README.md#documentation)
