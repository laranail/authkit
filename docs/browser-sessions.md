# Browser sessions

Enumerating the browsers a user is signed in on, and signing the others out.

## Why it exists

There was previously no way to list a user's sessions, and no "log out other devices" action — it
existed only as a side effect of changing a password. That side effect called Laravel's
`logoutOtherDevices()`, which rotates the remembered password hash and **deletes no rows**. The other
browsers stop working on their next request, but their rows stay in the `sessions` table, so anything
rendering a device list still shows them as active. Someone who changed their password precisely
because a laptop was stolen still saw that laptop signed in.

## Requirements

Both actions read the `sessions` table, so they need `SESSION_DRIVER=database` and the sessions
migration. With the file, cookie or array driver there is no per-user index to read.

`BrowserSessionService::isSupported()` reports which case you are in. Check it before rendering:
"you have no other sessions" and "this application cannot see your sessions" are very different
answers to give someone checking their account security, and returning an empty list for both would
say the first while meaning the second.

## Multiple models and guards

Laravel's `sessions` table stores only the numeric `user_id`, so two authenticatable models or guards
that share a primary key value must not be treated as the same population. AuthKit identifies the
owner from the guard login key already in Laravel's database session payload, and stamps an owner
account key into the session at sign-in for guards whose provider cannot be inferred that way. No
schema change is needed, and standard Laravel database sessions keep working.

Listing, `deleteFor()`, `deleteOthersFor()`, the `sessions.max_per_account` browser cap, and the
password change/reset/account deletion cleanups all apply this owner check, so one population can
never see, count, or remove another population's rows. A legacy row with no identifiable owner is
attributed to the primary configured model only when the application configures a single
authenticatable model; a multi-model application fails closed for such rows.

## Listing

```php
use Simtabi\Laranail\AuthKit\Contracts\ListBrowserSessionsInterface;

$sessions = app(ListBrowserSessionsInterface::class)->execute(
    user: $request->user(),
    currentSessionId: $request->session()->getId(),
);
```

Each entry carries `id`, `handle`, `ip_address`, `user_agent`, `last_activity` and `is_current_device`,
most recently active first. Show the `handle`, never the `id`: anyone holding a session id can ride
that session, while the handle is an HMAC of it keyed with the application key. The current device is flagged rather than filtered out, because a device list
missing its own entry reads as though something is wrong with it.

## Signing other devices out

```php
use Simtabi\Laranail\AuthKit\Contracts\LogoutOtherBrowserSessionsInterface;

$ended = app(LogoutOtherBrowserSessionsInterface::class)->execute(
    user: $request->user(),
    currentSessionId: $request->session()->getId(),
);
```

The action rotates the request's active guard; pass a third `guard:` argument to name one
explicitly, such as `guard: 'admin'` from a custom controller. Both halves are needed and neither is sufficient on its own. Rotating the remembered password hash is
what actually stops the other browsers on their next request; deleting the rows is what stops them
still being listed as active afterwards. A password change performs the same cleanup, and on a
non-database session driver the package's `web` middleware stack ends other browsers by comparing
the password hash stored in each session guard with the current password. An account with no
password is compared as the hash of nothing, so setting its first password ends its other browsers
too.

A verified email change has no new hash to compare, so it marks the account in the cache and a
session carrying an older mark is signed out: by the `web` group, and on the package's API routes
for a first-party SPA. A flushed cache forgets the mark. Routes of your own behind `auth:sanctum`
alone do not check it; use the `database` session driver where that matters.

## Signing one device out

A lost phone is signed out on its own, without the laptop beside it, by its handle:

```php
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;

$ended = app(BrowserSessionsInterface::class)->deleteFor(
    user: $request->user(),
    handles: [$handle],
    currentSessionId: $request->session()->getId(),
);
```

It deletes only the user's own sessions and never the current one; a handle naming another
account's session deletes nothing. The API's `DELETE /user/sessions` sits behind a fresh password
confirmation and also cycles the account's remember token, because a deleted row alone does not
sign a remembered browser out: its cookie signs it straight back in. The other browsers keep their
live sessions and need the password again only once those end. An application calling
`deleteFor()` itself does the same.

## Extending

`BrowserSessionService` owns the table name, the driver check and the current-device comparison, so
an application storing sessions elsewhere replaces that one class rather than every action above it.

---

[← Docs index](../README.md#documentation)
