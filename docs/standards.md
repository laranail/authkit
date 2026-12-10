# Standards

How authkit's defaults map to NIST SP 800-63B-4 and OWASP ASVS 5.0, where they depart, and what the
application still owns.

The package cannot make an application conformant on its own. It ships the authentication
controls with secure defaults; the transport, the session cookie, the mail transport, the hasher and
the assurance level the application needs are the application's. Read this page as a checklist for
both halves.

## Assurance levels

NIST SP 800-63B-4 defines three authentication assurance levels. Which one an application needs is
its own risk decision; this package supports the first two.

| Level | What it means | With authkit |
| --- | --- | --- |
| AAL1 | One factor | The defaults: a password under the NIST profile, or a passkey |
| AAL2 | Two factors, one of them replay-resistant, with a phishing-resistant option offered | `AUTHKIT_TWO_FACTOR_REQUIRED=true`, plus the session and token lifetimes below |
| AAL3 | A hardware-bound, phishing-resistant authenticator | Not offered |

For AAL2, set these alongside the requirement:

```env
AUTHKIT_TWO_FACTOR_REQUIRED=true
# @credential-literal-exempt: a lifetime in minutes, not a credential
AUTHKIT_TOKEN_EXPIRES_AFTER_MINUTES=1440
SESSION_LIFETIME=60
```

NIST asks for a definite overall reauthentication timeout, of no more than 24 hours at AAL2, and an
inactivity timeout of no more than one hour. The token lifetime covers the API. `SESSION_LIFETIME`
is Laravel's inactivity timeout for a browser session; Laravel has no overall timeout for one, so a
browser application at AAL2 adds its own, and does not offer "remember me".

## NIST SP 800-63B-4, item by item

| What NIST asks | Default | Where |
| --- | --- | --- |
| Passwords of at least 15 characters, or 8 when a password is only ever one of two factors | Met: 15, or 8 once a second factor is required for every account | [Passwords](passwords.md) |
| Accept passwords of at least 64 characters | Met: 64 | [Passwords](passwords.md) |
| No composition rules (no required digits, symbols or cases) | Met | [Passwords](passwords.md) |
| Compare new passwords against a blocklist | Met: a bundled common-password list, repetition, the account's own details, and Have I Been Pwned | [Passwords](passwords.md) |
| Verify the whole password, never a truncated one | Met: a password bcrypt would truncate is refused; argon2id has no such limit | [Passwords](passwords.md) |
| No periodic password changes | Met: passwords never expire | -- |
| Force a change on evidence of compromise | **Opt-in.** A command or a breached sign-in flags the account, and a middleware holds it to the password screen; needs a published migration | [Passwords](passwords.md#forcing-a-password-change) |
| Normalise Unicode passwords before hashing | **Opt-in**, NFKC, off by default; see below | [Passwords](passwords.md#unicode-normalisation) |
| No more than 100 consecutive failed attempts on one account | **On by default at 100**; the password stays disabled until it is reset or changed | [Account lockout](account-lockout.md) |
| At AAL2, at least one replay-resistant authenticator | Met: a TOTP code is refused a second time within its window, emailed and texted codes are single-use, and passkeys | [Two-factor](two-factor-authentication.md) |
| At AAL2, offer at least one phishing-resistant option | Met: passkeys are on by default | [Passkeys](passkeys.md) |
| Do not use email as an out-of-band authenticator | **Departure**, see below; off by default | [Security](security.md#the-second-factor-is-not-one-strength) |
| Treat SMS as a restricted authenticator, with an alternative offered | SMS is off by default; TOTP and passkeys are the alternatives | [Two-factor](two-factor-authentication.md) |
| Notify the subscriber when an authenticator is bound or removed, and on recovery | Met, on by default | [Security notices](security.md#security-notices) |
| Reauthenticate periodically | API tokens expire after 30 days by default (AAL1); see the AAL2 settings above | [API tokens](api-tokens.md) |

Two parts of the table depend on deployment:

- **TOTP replay protection lives in Laravel's cache.** Fortify records each accepted code there and
  refuses it again within its window. Servers that do not share one cache store (an `array` store,
  or a `file` store on each node) can each accept the same code once. Use a shared store.
- **Bcrypt truncates at 72 bytes**, which is why a longer password is refused under it. Set
  `HASH_DRIVER=argon2id` to accept the full 64 characters and more.

## Departures, and why

**Email as a second factor.** NIST says email is not an out-of-band authenticator. authkit keeps it
as an opt-in method, off by default, because against the common case (a leaked or reused password,
without mailbox access) it is a real defence, and because an application that cannot offer TOTP or
passkeys would otherwise offer no second factor at all. It adds no assumption the account did not
already rest on: the mailbox is already where a password reset goes. It is not TOTP's equal, and the
[security page](security.md#the-second-factor-is-not-one-strength) says so. Sign-in by emailed code is
one factor, at the assurance of a password-reset link, and never satisfies a second factor.

**Unicode normalisation is opt-in.** NIST recommends normalising a password before hashing it, so the
same password typed on two keyboards matches. `AUTHKIT_PASSWORD_NORMALIZE_UNICODE=true` turns it on,
with a migration path: a hash written before the switch still verifies, and is rewritten from the
normalised form at that account's next sign-in. It stays off by default because it needs the intl
extension, and because an application that also checks passwords outside authkit's flows would see
the two disagree. See [Passwords](passwords.md#unicode-normalisation).

**A forced change on evidence of compromise is opt-in.** It needs a column on the users table, which
an install should not add unasked, so it ships as a publish-only migration. See
[Passwords](passwords.md#forcing-a-password-change).

**Account lockout follows NIST, and can be relaxed.** NIST caps consecutive failed attempts on one
account at 100 and, at the limit, disables the authenticator until the subscriber binds it again. The
[account lockout](account-lockout.md) does exactly that by default: at 100 failures the password is
disabled until a reset or a change. Setting `duration_minutes` makes the lock lift after that many
minutes instead, which departs from NIST: an attacker who rotates addresses then gets another 100
attempts each period, and the login throttle, which limits per address and IP, does not bound that.

**The breach check fails open.** When Have I Been Pwned cannot be reached, the bundled list still
applies and the password is accepted, so an outage cannot stop registrations or resets.

## OWASP ASVS 5.0

The controls in ASVS's authentication and session-management chapters that live in an
authentication package are implemented here: credential throttling, account lockout, the password
policy above, single-use recovery codes, TOTP, passkeys, session regeneration at sign-in,
invalidation at sign-out, every other session and token ended on a password change or reset,
expiring scoped tokens, a step-up proof before a factor is disabled, and security notices.

The ones that live in the application are its own: HTTPS everywhere, `Secure`, `HttpOnly` and
`SameSite` session cookies, CSRF protection on its own routes, trusted proxies and hosts, security
headers, logging and monitoring, and a mail transport that actually delivers.

---

[← Docs index](../README.md#documentation)
