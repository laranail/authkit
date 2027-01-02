# Passwords

The password policy every registration, reset and password change validates against: NIST SP
800-63B-4's profile by default, or the application's own `Password::defaults()` when asked.

## What the default policy enforces

`laranail.authkit.passwords.policy` is `nist` unless set otherwise. It follows section 3.1.1.2 of
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html):

| Rule | Default | Why |
|---|---|---|
| Minimum length | 15 characters | NIST's minimum for a password that can be an account's only factor |
| Minimum when a second factor is required | 8 characters | NIST's minimum for a password that is always one of two factors; applies only while `two_factor.required` is on |
| Maximum length | 64 characters | NIST asks that at least 64 be accepted |
| Composition rules | none | NIST forbids them: "must contain a digit" pushes people to predictable substitutions and adds no strength |
| Common passwords | refused | the bundled list, case-insensitive |
| Repetition | refused | one unit repeated, when the unit is four characters or fewer or is itself a common password |
| The account's own details | refused | the service's name, and any word of four or more characters from the submitted email's local part, name or login identifier |
| Breached passwords | refused | Have I Been Pwned's range API, on by default |
| Longer than the hasher stores | refused | bcrypt reads only 72 bytes; see below |

Periodic rotation is not imposed, and pasting is never blocked: NIST forbids the first and asks that
the second be allowed.

## Showing the rules

A form that does not say how long the password must be sends most first submissions back: the
minimum is 15 characters, which few people guess. `AuthKit::passwordRequirements()` describes the
policy `passwordRules()` validates against, read from the same settings:

```php
AuthKit::passwordRequirements();
// ['policy' => 'nist', 'min_length' => 15, 'max_length' => 64, 'checks_breached' => true,
//  'mixed_case' => false, 'letters' => false, 'numbers' => false, 'symbols' => false]
```

With the `application` policy it describes Laravel's `Password::default()`, including any
composition rules it sets. An unknown policy throws, as validation does. authkit-preset shows it
under every new-password field.

## The bundled list

`resources/passwords/common.txt` holds the 11,611 entries of 8 or more characters from the list of
30,000 common passwords that zxcvbn ships, taken from `bjeavons/zxcvbn-php` 1.4.2 and licensed MIT.
The licence and the provenance are in `resources/passwords/LICENSE`. Entries shorter than 8 characters
are left out because the length rule already refuses them. The list is read once per process and never
touches the network.

## The breach check

Laravel's `uncompromised()` rule sends the first five characters of the password's SHA-1 hash to
`api.pwnedpasswords.com/range/`, with padding, and compares the suffixes it gets back locally. The
password and its full hash never leave the server. When the service is unreachable, the rule treats
the password as not found: an outage never blocks a sign-up, and the bundled list still applies.

An unanswered lookup is logged as a warning and dispatched as `Events\BreachCheckUnavailable`
(`int $status`, 0 when no response arrived), so you can alert on it. Set
`passwords.report_breach_outage` to `false` to silence both. This applies to Laravel's own verifier;
one your application binds is left as it is.

Turn it off with `AUTHKIT_PASSWORD_CHECK_BREACHED=false` where outbound requests are not allowed. The
other rules keep working without it.

## bcrypt and long passwords

bcrypt, Laravel's default hashing driver, reads only the first 72 bytes of a password. A longer one is
accepted and hashed as its first 72 bytes, so two passwords sharing those bytes are the same password.
NIST forbids truncation. A 64-character password can pass 72 bytes once it holds non-ASCII
characters, so under bcrypt the policy refuses anything over 72 bytes with a message that says why.

argon2id has no such limit and is the hasher OWASP recommends first. To use it:

```env
HASH_DRIVER=argon2id
```

Existing bcrypt hashes keep verifying, and Laravel rehashes each one on the user's next sign-in.

## Requiring a second factor

`AUTHKIT_TWO_FACTOR_REQUIRED=true` makes every account hold a second factor, and the password minimum
drops to `min_length_with_second_factor` (8). The lower minimum applies to everyone at once, because
under the switch no account can be signed in with a password alone. A per-account minimum would leave
a short password as the only factor the moment its owner disabled the factor. See
[Two-factor authentication](two-factor-authentication.md#requiring-a-second-factor).

## Using the application's own policy

An application that already sets `Password::defaults()` can keep its own rules:

```env
# @credential-literal-exempt: a policy name, not a credential
AUTHKIT_PASSWORD_POLICY=application
```

Every rule above then comes from `Password::default()`, and none of the package's own checks run.

## Settings

| Key | Env | Default |
|---|---|---|
| `passwords.policy` | `AUTHKIT_PASSWORD_POLICY` | `nist` |
| `passwords.min_length` | `AUTHKIT_PASSWORD_MIN_LENGTH` | `15` |
| `passwords.min_length_with_second_factor` | `AUTHKIT_PASSWORD_MIN_LENGTH_WITH_SECOND_FACTOR` | `8` |
| `passwords.max_length` | `AUTHKIT_PASSWORD_MAX_LENGTH` | `64` |
| `passwords.check_breached` | `AUTHKIT_PASSWORD_CHECK_BREACHED` | `true` |
| `passwords.report_breach_outage` | `AUTHKIT_PASSWORD_REPORT_BREACH_OUTAGE` | `true` |
| `passwords.end_sessions_on_reset` | `AUTHKIT_PASSWORD_RESET_ENDS_SESSIONS` | `true` |
| `passwords.normalize_unicode` | `AUTHKIT_PASSWORD_NORMALIZE_UNICODE` | `false` |
| `passwords.require_change_when_breached` | `AUTHKIT_PASSWORD_REQUIRE_CHANGE_WHEN_BREACHED` | `false` |
| `passwords.history` | `AUTHKIT_PASSWORD_HISTORY` | `false` |
| `passwords.strength` | `AUTHKIT_PASSWORD_STRENGTH` | `false` |

A minimum below 8, or a maximum below 64 or below the minimum, throws when the first password is
validated and names the setting. An unknown `policy` throws too, rather than falling back to
something weaker than what was asked for.

## Known limits

- **The account's own details are read from the submitted form.** Registration and reset submit the
  email, so both are checked against it. A password change submits only the passwords, so it is
  checked against the service's name alone.
- **Passwords are not Unicode-normalised unless you turn it on.** With
  `AUTHKIT_PASSWORD_NORMALIZE_UNICODE` off, which is the default, Laravel hashes the bytes it receives,
  and two spellings of one character are two passwords. See [Unicode normalisation](#unicode-normalisation).
- **Normalisation covers authkit's own flows.** A password the application hashes or checks itself,
  or through Fortify's `authenticateUsing()` or `confirmPasswordsUsing()` callbacks, is not
  normalised. Neither is the password Fortify's own two-factor redirect checks, which runs only when
  Fortify's `two-factor-authentication` feature is on; authkit's default features leave it off.

## Unicode normalisation

NIST SP 800-63B-4 asks for a password to be normalised before it is hashed, so the same password
typed on two keyboards, or pasted from two applications, is one password. An accented letter can
arrive as one code point (U+00E9) or as a letter and a combining accent (U+0065 U+0301), and a
full-width letter from an East Asian input method is a different code point from the plain one.

```env
# @credential-literal-exempt: a switch, not a credential
AUTHKIT_PASSWORD_NORMALIZE_UNICODE=true
```

With it on, authkit uses NFKC:

- **Every password authkit sets** -- at registration, reset, change, and when signing other browsers
  out -- is hashed from its NFKC form.
- **Every password authkit checks** -- sign-in through the API, `AttemptEmailPasswordLogin` and
  Fortify's own `POST /login` when its browser routes are explicitly mounted, the current-password
  rule, password confirmation in the browser and over the API, session unlock, account deletion,
  two-factor enrolment and identity linking -- is checked in its NFKC form first, then as received.
- **A hash written before the switch** therefore still verifies. When only the form as received
  matches, the hash is rewritten from the NFKC form during that successful sign-in, through the
  guard's user provider. That is not a password change: no `PasswordUpdated` event fires, and no
  session or token ends.

NFKC rather than NFC because the compatibility forms (full-width letters, ligatures, superscript
digits) are exactly what differs between input methods, and NIST names NFKC or NFKD. NFKC rather than
NFKD because it keeps the stored form short.

It needs the PHP **intl** extension. Laravel installs a polyfill that defines `Normalizer` without it,
and authkit will not hash through that: a password hash must not depend on Unicode tables that move
with a Composer update. With the option on and the extension missing, every password authkit hashes or
checks throws, naming the extension, and `php artisan laranail::authkit.doctor` fails. Install
`ext-intl` before turning it on.

The global `hash` driver is left alone, so code outside authkit's flows hashes exactly as before.

## Whether a password was chosen

An account a provider created holds a random password nobody knows, and the password column cannot
tell it from one its holder chose. The account's password state can: registration, a reset and a
change record that the holder chose it, and [claiming an account](pre-registered-accounts.md) records
that nobody did, because the password is then one nobody chose.
`ChosenPasswordsInterface::chosen()` answers `true` or `false` once that is known and `null` until
then, so a caller keeps its old behaviour rather than guess.

authkit-social-login asks it before unlinking an account's last provider. A page can ask it to offer
"Set a password" rather than "Change password". Accounts that existed before it was recorded answer
`null` until they next choose a password.

The state is laranail/password's `laranail_password_states` row, one per account, reached as
`$user->passwordState()` once the model uses its `HasPasswordHistory` trait. Nothing is added to the
users table:

```bash
composer require laranail/password
php artisan migrate
```

Without that package nothing stores the fact and the answer is `null`. The `password_set_at` column an
earlier release could add is no longer read: [move what it held](upgrading.md#password-facts-live-in-the-password-state-row).

## Forcing a password change

NIST SP 800-63B-4 asks for a forced change on evidence that a password is compromised. authkit flags
the account; the flag holds it to the routes that change a password until it does.

The flag, and the reason it was set, live in the same `laranail_password_states` row, so installing
laranail/password and running `php artisan migrate` is all it takes and the users table is
untouched:

```bash
composer require laranail/password
php artisan migrate
```

Until that package is installed, no account is treated as flagged, and flagging one fails with that
instruction. The `password_change_required_at` column an earlier release could add is no longer read:
[move what it held](upgrading.md#password-facts-live-in-the-password-state-row). A new password lifts
the flag.

**Flagging an account.** From the command line, by numeric id or by any login column:

```bash
php artisan laranail::authkit.require-password-change ama@example.com "found in a credential dump"
```

Or from code, through `PasswordChangeRequirementsInterface::flag($user, $reason)`. Either fires
[`PasswordChangeRequired`](events.md), once: an account already flagged keeps its first timestamp.

**Holding the account.** Put the `laranail-authkit-password-change` middleware after authentication on
the routes a flagged account must not reach:

```php
Route::middleware(['auth', 'laranail-authkit-password-change'])->group(function () {
    Route::get('/dashboard', DashboardController::class);
});
```

A flagged account can still reach the routes named `logout`, `password.*`, `user-password.*` and
`user-confirm-password.*`, with or without a prefix. Anything else answers a JSON request with `403`:

```json
{ "status": "failed", "data": { "reason": "password_change_required", "message": "Change your password to continue." } }
```

and redirects a browser to `user-password.edit` -- under the current route's own name prefix first, so
a multi-guard preset sends each guard to its own screen -- or answers `403` when the application has no
such route. authkit does not add the middleware to its own API routes, so an application decides where
it applies.

**Lifting the flag.** Any new password lifts it: a change through `UpdateUserPassword` or a reset
through `ResetUserPassword`. `PasswordChangeRequirementsInterface::clear($user)` lifts it by hand.

**Flagging a breached password at sign-in.** With
`AUTHKIT_PASSWORD_REQUIRE_CHANGE_WHEN_BREACHED=true` and `AUTHKIT_PASSWORD_CHECK_BREACHED` on, a
password that has just signed in is looked up in Have I Been Pwned, by the first five characters of
its SHA-1 hash as at registration, and a hit flags the account with reason `breached`. The sign-in
itself succeeds; the flag does the rest. An unreachable service flags no one. Off by default, because
it adds a network call to every password sign-in. It covers authkit's own sign-in and Fortify's
`POST /login` when its browser routes are explicitly mounted; a sign-in through an application's
`Fortify::authenticateUsing()` callback is the application's to check.

## Refusing a password used before

`passwords.history` refuses a new password that matches the account's current one or any it has
remembered, and remembers each password a change or a reset replaces. It needs
[laranail/password](https://github.com/laranail/password), which keeps the hashes
and decides how many (`LARANAIL_PASSWORD_HISTORY_KEEP`, 5 by default). Laranail packages install
from their git repositories, not Packagist, so add it and `laranail/console`, which it requires, beside
the entries in [installation](installation.md#point-composer-at-the-repositories):

```json
{"type": "vcs", "url": "https://github.com/laranail/password.git"},
{"type": "vcs", "url": "https://github.com/laranail/console.git"},
```

```bash
composer require laranail/password
php artisan migrate
```

```dotenv
AUTHKIT_PASSWORD_HISTORY=true
```

It is off by default because NIST SP 800-63B-4 asks for no history: a reused password is not weaker
for having been used before by its own holder. Turn it on where a regime asks for it, such as
PCI DSS 4.0 requirement 8.3.7 (the last four). Switched on without the package, the first password
change throws and names it.

What it does, and why:

- **Only hashes, only chosen passwords.** The replaced hash is copied, never the password. A
  password nobody chose, such as the random one a provider or a [claim](pre-registered-accounts.md)
  writes, is not remembered once the account's origin is recorded ([above](#whether-a-password-was-chosen)).
  An account whose origin nobody recorded has its replaced password remembered, which is the safe
  side: a claim's random hash may be remembered, which nobody can type.
- **Both Unicode forms.** A hash written before `normalize_unicode` was on is of the bytes as typed,
  one written after is of the normal form, so a candidate is checked in both.
- **Fails closed.** A history that cannot be read refuses the change, and one that cannot be written
  leaves the old password in place: the hash is remembered in the transaction that writes the new
  password. laranail/password's `on_store_error=degrade` lets a change through an unreadable history;
  `fail`, the default, refuses it with a message on the field.
- **Not on an unproven account.** A reset that claims an account whose address was never verified
  is not checked against the history, which was its registrant's, and the claim forgets it.
- **Forgotten with the account.** Deleting the account drops its history on both the soft and the
  hard path, whenever the package is installed, so turning the switch off later leaves nothing behind.

authkit remembers the hash itself, in the change's transaction, and only for chosen passwords.
laranail/password ships no model observer to compete with it: the one the retired package had was
removed, because it fired on any save touching the column -- a seeder, a factory, a bulk rehash --
and filled the archive with entries no human ever set.

### When the password changed

`GET /api/auth/user/password` answers what an account page shows, and never a hash:

```json
{
  "status": "success",
  "data": {
    "password": {
      "chosen": true,
      "change_required": false,
      "changes": ["2026-12-10T09:30:00+00:00", "2026-09-02T17:05:12+00:00"]
    }
  }
}
```

`changes` lists when the password changed, newest first, one entry per remembered password, and is
`null` while history is off. Every repository answers it: the times are part of `HistoryRepository`
itself, not a separate interface a store might or might not implement. `chosen` is `null` until an
origin is recorded for the account.

## Scoring strength

`passwords.strength` adds [laranail/password](https://github.com/laranail/password)'s
zxcvbn score to the rules, so a password that meets the length and list checks but is guessable, such
as a walk along the keyboard, is refused. The form's email, name and login fields count against it.
The floor is laranail/password's own `LARANAIL_PASSWORD_MINIMUM_SCORE` (3 of 4), read into the
shared `PasswordPolicy` that the generators read too. It installs from git the same way:

```json
{"type": "vcs", "url": "https://github.com/laranail/password.git"},
{"type": "vcs", "url": "https://github.com/laranail/console.git"},
```

```bash
composer require laranail/password
```

```dotenv
AUTHKIT_PASSWORD_STRENGTH=true
```

`AuthKit::passwordRequirements()` reports it as `scores_strength`. A score cannot be described ahead
of time the way a length can, so a form that wants a meter uses laranail/password's own meter endpoint.
Off by default: NIST SP 800-63B-4 asks for length and a blocklist, not a score.

## After a reset

A reset is how someone takes an account back. With `end_sessions_on_reset` on, which is the default,
the reset revokes every API token and deletes the account's rows from the sessions table, so a
browser an intruder signed in from is signed out. Without the database session driver there are no
rows to delete, so the package's `web` middleware stack checks the password hash stored in every
signed-in session guard and ends any session whose hash no longer matches the account. The cleared
remember token stops "remember me" cookies too. A password change does the same for every browser
except the one that made the change, including a change made over a bearer token or on a guard other
than the default.

---

[← Docs index](../README.md#documentation)
