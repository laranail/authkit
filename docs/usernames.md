# Usernames

Tracking for the handle `login.identifiers` can authenticate against: a reserve window on handles
somebody has given up, a cooldown on how often one account may change its own, and a timeline an
account page can show. Built the way [password history](passwords.md) is, and off by default.

## What this is not

It does not add a `username` column to an existing `users` table, and it does not validate the shape
of a handle. Auth Kit does not own that table; [Login](login.md) says where the column comes from and
what the application owns. What this page covers is what happens when a handle *changes*.

## Turning it on

```php
// config/laranail/authkit.php
'usernames' => [
    'history'           => true,
    'reserve_days'      => 30,
    'change_every_days' => 0,
    'connection'        => null,
    'table'             => 'authkit_username_history',
],
```

`history` is off by default. It is a new record about people, kept in clear, so an application asks
for it rather than inheriting it. On, `authkit_username_history` must exist: `php artisan migrate`
creates it with every other table Auth Kit owns, and a missing table is reported with the command to
run rather than swallowed.

The cooldown reads `username_set_at`, which is **publish-only**, because it alters the application's
users table:

```bash
php artisan vendor:publish --tag=laranail::authkit-username-migrations
php artisan migrate
```

Without that column every change is permitted. The column cannot tell an account that has never
changed its handle from one whose change nobody recorded, and between those two the permissive
answer is the honest one.

## The reserve window

A handle somebody gave up last week still points at them in other people's links, screenshots and
memories. Handing it straight to a stranger is an impersonation surface that a uniqueness constraint
cannot see, because as far as the database is concerned the column is free.

So for `reserve_days` after a handle is released, another account is refused it:

```json
{
  "message": "The given data was invalid.",
  "errors": { "username": ["That username was recently in use. Choose another."] }
}
```

Three things follow from how it is enforced.

- **The account's own earlier handles are never refused.** Taking your old name back is not
  impersonation, and refusing it would be the surprise.
- **It is a validation rule**, `Rules\UsernameNotRecentlyHeld`, so the refusal arrives beside the
  field the reader just typed in rather than as an abort. `Rule::unique` still does its own job: the
  live column is the database's business, and this is the half the constraint cannot answer.
- **`reserve_days => 0` reserves nothing.** It does not mean "reserve for ever".

## The cooldown

`change_every_days` is how long an account waits between its own changes. `0` is no wait. A change
made too soon fails validation on `username`, with the date it may next change in the message.

This is about one account's own churn, not about who else held the handle, which is why it is read
from `username_set_at` and works with history off and the table empty.

## What is kept, and what is not

One row per released handle: the account as a keyed digest, the handle in clear, and when it was
released.

The handle is in clear, and that is the one deliberate difference from password history, which keeps
hashes. A password hash answers the only question asked of it, and keeping the value would be a
disclosure with no capability behind it. A username is not a secret, and the question here — did
somebody else have this recently? — is about the handle rather than about an account. A digest would
answer equality against a guess and nothing more, while making the row unreadable to the person who
has to explain a refusal.

What is **not** kept or returned:

- No earlier handle leaves the server. `GET /user/username` reports the current handle, when the next
  change is allowed, and the timestamps of earlier changes — never the handles themselves. The values
  are kept to enforce the window on the way in, not to display on the way out.
- `Events\UsernameChanged` carries the account's model class, its id and the moment of the change.
  Neither handle is in the payload: a listener that logged them would rebuild, in the application's
  own log, the record this feature keeps in one bounded place with a window on it.
- Deleting an account drops its rows, in the same transaction as everything else `Actions\DeleteUser`
  clears. That runs whether or not history is on, so turning it off later strands nothing.

## Reading the status

```http
GET /api/auth/user/username
```

```json
{
  "status": "success",
  "data": {
    "username": {
      "current": "ama2",
      "change_allowed_at": "2026-12-18T09:00:00+00:00",
      "changes": ["2026-12-11T09:00:00+00:00"]
    }
  }
}
```

`changes` is `null` while history is off, and `change_allowed_at` is `null` when a change is allowed
now. The route sits under the same feature as the endpoint that changes a profile: a page that cannot
change the username has nothing to do with this.

## Changing a username

`PUT /api/auth/user/profile-information` accepts `username` beside `name` and `email`. It is
`sometimes` and nullable, so a form that does not collect a handle is unaffected, and giving one up
is allowed.

The handle is lowercased before validation, as the address is, because `@Ama` and `@ama` are one
handle and comparing them as typed would let a duplicate past both uniqueness and the reserve window.

The remembered row and the column that replaced it are written in one transaction. A history row left
behind by a change that then failed would reserve a handle nobody gave up.

---

[← Docs index](../README.md#documentation)
