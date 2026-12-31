# Login

Use `AttemptEmailPasswordLogin` to validate credentials and obtain an `AuthResult`:

```php
use Simtabi\Laranail\AuthKit\Actions\AttemptEmailPasswordLogin;
use Simtabi\Laranail\AuthKit\Actions\LoginUser;

$result = app(AttemptEmailPasswordLogin::class)->execute(
    request: $request,
    guard: 'web',
);

if (! $result->isPassed()) {
    return back()->withErrors(['email' => 'Invalid credentials']);
}

app(LoginUser::class)->execute($result->user, 'web');
```

`AuthResult` distinguishes passed, failed, and throttled attempts. The limiter key combines the guard, lowercased submitted email, and client IP; failed attempts increment it and a successful attempt clears it. Handle throttling separately so users receive an appropriate retry message.

These are low-level actions. The shipped API/preset login controllers additionally enforce enrolled
TOTP challenges; preserve those checks in a custom pipeline. A direct `LoginUser` call does not
perform the factor challenge.

`LoginUser` creates the session and regenerates it. `LogoutUser` logs the user out, invalidates the session, and regenerates the CSRF token. For controller-based integration, extend `AbstractAttemptEmailPasswordLoginController` and customize `passed()`, `failed()`, or `throttled()`; extend `AbstractLogoutController` and customize `loggedOut()`.

The default guard is `web`; change it with `AUTHKIT_GUARD` or pass the intended guard explicitly. Use the same guard for credential validation and session login.

## Signing in with a username

Email is the only identifier out of the box, which is the behaviour this package has always had.
Accept usernames by naming the columns an identifier is matched against:

```php
// config/laranail/authkit.php
'login' => [
    'field'       => 'login',
    'identifiers' => ['email', 'username'],
],
```

`field` is the request input the identifier arrives in. It stays `email` by default so existing
forms and API clients are untouched; rename it once the field no longer only holds an address.
`identifiers` are user columns, tried in the order given, and the first account whose password
also matches is the one signed in.

Validation follows the list rather than being configured twice. With email alone the identifier is
validated as an address; with anything wider that rule is dropped, because a username is not an
address and validating one as an address rejects every username before the lookup runs.

Request throttling remains keyed on the submitted identifier, IP and guard. Optional
[account lockout](account-lockout.md) instead follows the resolved account across identifiers and
login surfaces, and persists independently of throttle windows. An identifier that resolves no
account is counted under a keyed decoy lockout with the same threshold and duration, so the locked
response does not reveal whether the account exists. Decoys emit no `AccountLocked` or
`AccountUnlocked` event.

Those two stop an attempt. Optional [suspicious login detection](suspicious-login.md) does the
opposite: it lets the sign-in through and reports it, scoring each success against the account's
own history so a password that was guessed rather than known still reaches the account holder's
inbox. All three are independent, and none of them is on by default.

### The application owns the username column

Auth Kit resolves whatever user model the application configures and does not own the users table,
so it ships no migration that adds a column to one. Adding a `username` column to an existing
`users` table, and its registration validation, is the application's job. A package that does not
own a table must not migrate it.

The one place Auth Kit does declare the column is the **base** users table -- the starter schema
`php artisan laranail::authkit.install-base` publishes, which the application then owns outright.
There it is `nullable()->unique()`, because a column `login.identifiers` can authenticate against
must not resolve two accounts. An application that already has a `users` table is untouched by
that, and adds the column itself.

Nothing stops one account's username from equalling another account's address. The password is
checked against each candidate rather than only against the first row found, so the username's
owner can still sign in; enforce uniqueness across both columns if you would rather that
ambiguity could not arise.

`CheckEmailExists` is deliberately not widened to usernames. It answers whether an address is
registered, and extending it would add a username-enumeration surface that nothing here needs.

## Requiring a proven email address

`login.require_verified_email` refuses a sign-in whose account has not verified its address. It is
**off** by default: every application that has installed this package until now could sign in with
an unproven address, and a setting that changes who gets in has to be asked for.

```php
// config/laranail/authkit.php
'login' => [
    'require_verified_email'               => true,
    'verification_resend_cooldown_seconds' => 120,
],
```

With it on, a correct password for an unverified account is answered **403** rather than a token or
a session:

```json
{
  "status": "email_unconfirmed",
  "data": {
    "message": "Confirm your email address to sign in. Check your inbox for the verification link.",
    "verification_sent": true,
    "resend_available_in": 120
  }
}
```

Six things about that answer are deliberate.

- **403, never 401.** The credentials were accepted. A 401 tells a client the password was wrong,
  and it would show "invalid credentials" to somebody who needs to read their email.
- **Its own status, not a failure.** `AuthStatus::Unconfirmed` is a fifth case beside `Passed`,
  `Failed`, `Throttled` and `Locked`. A subclass that answers the statuses itself with an
  exhaustive `match` gets an `UnhandledMatchError` until it handles this one -- at the one place
  that must decide, which is the point of matching exhaustively.
- **The refusal is the resend.** `POST /email/verification-notification` sits behind an API token,
  and a client refused a sign-in holds none, so pointing at it would be a dead end. Rather than
  mint a token for an account that has not proved its address, the refused attempt sends the mail
  itself. `verification_sent` says whether this attempt sent one.
- **One mail per cooldown, keyed on the account.** Otherwise somebody holding a correct password
  could make a mailbox ring by signing in repeatedly. `resend_available_in` is about the mail and
  never about retrying the sign-in, which this refusal does not throttle. Set the cooldown to `0`
  to send on every attempt.
- **A refused attempt does not spend the login rate limit.** The password was right; counting it
  would lock the account out of the one thing it can still do, which is read its email and come
  back.
- **A wrong password is still a failure.** The refusal is reached only after the password proves
  out, so it cannot tell an attacker that an address is registered or that its account is
  unverified.

It also dispatches `Events\AuthenticationFailed` with the reason `email_unconfirmed`, so an
application's own audit trail can tell this apart from a bad password.

### It needs `MustVerifyEmail`

The gate asks `Support\EmailVerification`, which asks the user model for
`Illuminate\Contracts\Auth\MustVerifyEmail` -- exactly what the framework's own `verified`
middleware asks. A model without the contract has no unproven addresses, so the setting cannot
refuse anybody, and turning it on changes nothing. Implement the contract on the model first.

This is independent of `EmailVerification::assertVerified()`, which refuses *adding a new way into*
an unproven account (see [Pre-registered accounts](pre-registered-accounts.md)). That one has
always been on; this one gates the front door and is opt-in.

---

[← Docs index](../README.md#documentation)
