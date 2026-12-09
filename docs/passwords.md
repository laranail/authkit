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
| `passwords.end_sessions_on_reset` | `AUTHKIT_PASSWORD_RESET_ENDS_SESSIONS` | `true` |

A minimum below 8, or a maximum below 64 or below the minimum, throws when the first password is
validated and names the setting. An unknown `policy` throws too, rather than falling back to
something weaker than what was asked for.

## Known limits

- **The account's own details are read from the submitted form.** Registration and reset submit the
  email, so both are checked against it. A password change submits only the passwords, so it is
  checked against the service's name alone.
- **Passwords are not Unicode-normalised.** NIST asks for NFKC or NFKD normalisation before hashing.
  Laravel hashes the bytes it receives, and normalising now would stop every existing password that
  holds a non-normalised character from verifying. The two forms of such a password are therefore
  different passwords.

## After a reset

A reset is how someone takes an account back. With `end_sessions_on_reset` on, which is the default,
the reset revokes every API token and deletes the account's rows from the sessions table, so a
browser an intruder signed in from is signed out. Without the database session driver there are no
rows to delete. The cleared remember token still stops "remember me" cookies, but an open session
lasts until it expires. Add Laravel's `auth.session` middleware to end those sessions on their next
request.

---

[← Docs index](../README.md#documentation)
