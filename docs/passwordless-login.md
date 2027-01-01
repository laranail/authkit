# Sign in with a one-time code

A password alternative at the assurance of the password-reset link this package already ships. Opt-in, off by default.

## What this is, and what it is not

A code sent to an address the account already holds, exchanged for a bearer token. It is **one
factor**, it **creates no accounts**, and it is **not an identity system**.

It is deliberately not called "passwordless login" in prose, because that name obscures all three
of those. The configuration key stays `passwordless` for brevity.

What it is worth, precisely: anyone who can read the registered mailbox can already take the account
by resetting the password, so signing in with a code sent there **adds no new trust assumption**. It
is a different route to the assurance the application already accepts, not a weaker one — and not a
second factor, which is enforced structurally below.

## Enable it

```env
AUTHKIT_PASSWORDLESS_ENABLED=true
```

Both endpoints are absent until then — not refusing, absent. Nothing is ever enrolled in this flow,
so the flag has no account state it could be waiving, which is why a plain route gate is right here
and wrong for a second factor.

`channels.sms` ships off separately. See [security](security.md) for why.

## Start

```http
POST /api/auth/passwordless/start
{ "email": "ama@example.com", "channel": "email" }
```

```json
{ "status": "code_sent",
  "data": { "challenge_token": "<64 hex characters>", "expires_in": 600,
            "code_expires_in": 600, "resend_available_in": 60 } }
```

**Always `202`, always this shape**, registered or not. Note what is absent: there is **no
`destination_hint`**. The two-factor challenge carries one because a password has already been
proved; here a hint would hand the registered address to anyone who can guess an identifier.

There is no separate resend endpoint. Issuing a code replaces the identifier's previous one, so a
resend is a second `start` and inherits its limits.

## Verify

```http
POST /api/auth/passwordless/verify
{ "challenge_token": "<from the start response>", "code": "<the code the user received>" }
```

| Outcome | Response |
|---|---|
| No factor enrolled | `200` with a bearer token |
| A factor enrolled | `202 mfa_required`, the ordinary challenge |
| Wrong, expired or unregistered | `422` |
| Right code, account locked | `429` |

## Why the response never says whether an account exists

The uniform body is only half of it. "A code row exists" against "it does not" is the same oracle
one layer down, so the non-disclosure is **structural**:

- An unknown identifier mints a **real code row**, under an identifier derived from what was
  submitted rather than from an account, and a challenge token cached with `user_id: null`. Nothing
  is ever sent to it.
- Every query at verification is therefore identical for the code store — the attempt reservation,
  the token comparison, the exhaustion delete. That is the part an attacker can amplify.
- **No event is dispatched** for an unknown identifier. An `OneTimeCodeSent` with no user, or a
  rejection naming the identifier, would move the oracle into the application's own audit log, where
  it would look like diligence. `PasswordlessCodeRejected` carries no identifier for this reason and
  has no `unknown_identifier` reason.
- A delivery failure for a *known* identifier is also swallowed, because reporting it would separate
  "registered but undeliverable" from "not registered".

Wrong codes run out at the same count, `one_time_code.verify_max_attempts`, and answer the same
`429`: a registered address is counted per account, an unregistered one per submitted identifier. A
locked account is told so only once the right code is presented.

**Delivery is queued.** Sending a code takes longer than not sending one, so a registered address's
code goes out from the queue (`Jobs\DeliverOneTimeCode`, encrypted, tried once). **Run a queue
worker**, or no code arrives; on the `sync` connection it is sent inside the request again, and
`passwordless.queue_delivery` set to `false` does the same deliberately.

**What is not equalised, stated plainly.** Queueing a job still costs the registered branch one
write; timing equalisation is best-effort and is not asserted. One account reached by two identifiers shares one guess budget, which two unregistered
identifiers do not. The guaranteed properties are the identical status, body and header set, no
notification and no event.

**The cost to a real user.** Someone who mistypes their address is told a code was sent and waits
for one that will never arrive. There is no server-side fix that keeps the property. The mitigations
are client-side: echo the address back on the next screen, put "use a different address" beside the
code field, and keep password sign-in on the same screen.

**There is no `disclose_unknown_identifier` switch.** It would be a one-line way to undo this, and
the first support ticket would set it permanently. An application that wants enumeration can route
`CheckEmailExistsController` itself — already written, already bound — where a reviewer can see the
choice.

## An account with a second factor still completes its challenge

A code proves possession of a mailbox or a number. If it also carried `two-factor:verified`, mailbox
access would walk through every route behind `laranail-authkit-two-factor` — the whole protection a
TOTP user bought.

So the only path that reaches the token issuer is the one where no factor is enrolled. The other
returns `202 mfa_required` with the ordinary challenge token, consumed by the ordinary
`POST /api/auth/two-factor/challenge`, and sends the challenge its own code. The codes are bound per
step, so the sign-in code cannot complete the challenge.

**The awkward case, and why it is taken anyway.** An email-factor account signing in by email code
receives two codes in one mailbox for no added assurance. Refusing same-channel sign-in at `start`
would need a non-uniform response and reopen enumeration; skipping the challenge would be the
fail-open this section exists to prevent. So the consistent branch is taken.

Pair them so it does not arise: sign-in by email with a TOTP factor, or sign-in by SMS with an email
factor. A population that needs high assurance should have this flow off.

## A first sign-in claims an unverified account

An emailed code proves the mailbox exactly as a reset link does. On an account whose address is
still unverified, verifying the code removes every way into the account its registrant could have
added -- including a second factor, so the address's owner is not challenged for a code only the
registrant can produce -- and marks the address verified. An SMS code proves a number the registrant
chose, so it claims nothing. See [pre-registered accounts](pre-registered-accounts.md).

## No account is created on first use

Three reasons, and the second is decisive:

1. `Fortify::createUsersUsing()` runs the application's own registration validation, which a
   code-only signup cannot supply.
2. **With the uniform "code sent" response, creating on first use turns `start` into an
   unauthenticated account-creation endpoint** that fabricates a row for every typo and every
   enumeration probe. Non-disclosure and account creation are directly incompatible: the server
   cannot tell the caller it did not recognise them.
3. It manufactures exactly the password-less accounts [account deletion](account-deletion.md)
   records as unable to complete the deletion flow.

Changing this is a feature with its own design, not a flag: a registration opt-in, a
password-optional `CreateNewUser`, a current-password check made optional for a null-password
account, a code step-up in place of `DeleteAccountController`'s password confirmation, and a
decision about what the uniform response does when creation fails validation.

## Lockout and audit

**The lockout is honoured but never fed.** A wrong code does not record a lockout failure. The
asymmetry is deliberate: that counter is driven by *password* failures, and an attacker who starts
this flow against a victim's address holds a challenge token — if a wrong code fed the counter they
could burn it to the threshold and lock the victim out of password sign-in, a free denial of service
against an account they cannot otherwise touch. Code guessing is already bounded by the store's
attempt budget and the per-account verification budget, neither of which denies the victim anything.

A successful sign-in is recorded with `LoginRiskAssessor::record()`, so
[suspicious login detection](suspicious-login.md) sees it. It is **not** done by dispatching a
synthetic `Illuminate\Auth\Events\Login`, which would be a lie other packages' listeners act on and
would route into this package's own lockout listener, which throws mid-action.

> API logins are not risk-scored on the password path, and never have been — `apiPassed()` mints a
> token without logging a guard in, so it dispatches no `Login`. That is pre-existing and separate.
> This flow calls the assessor explicitly rather than inheriting the gap.

## Configuration

| Key | Default | What it does |
|---|---|---|
| `passwordless.enabled` | `false` | Registers both endpoints |
| `passwordless.channels.email` | `true` | Allows `channel=email` |
| `passwordless.channels.sms` | `false` | Allows `channel=sms`; a channel must also be registered |
| `passwordless.queue_delivery` | `true` | Sends the code from the queue, as an encrypted job |
| `passwordless.challenge_expiration_minutes` | `10` | Challenge-token lifetime |
| `passwordless.attempts_per_minute` | `5` | The routes' named limiter, per address |

Sends and verifications are additionally bounded per account by the
[one-time code](one-time-codes.md) limits.

## Events

| Event | Carries |
|---|---|
| `PasswordlessCodeAccepted` | model class, id, channel, whether a second factor follows |
| `PasswordlessCodeRejected` | `reason` only — `challenge_expired` or `invalid_code` |

Neither carries a code, an address or an identifier.

## The browser flow is the preset's

These are token endpoints on the `api` group, which has no session, so there is no CSRF step and no
cookie. A session-based sign-in by code belongs in
[`laranail/authkit-preset`](https://github.com/laranail/authkit-preset) alongside its other browser
scaffolding.

---

[← Docs index](../README.md#documentation)
