# Pre-registered accounts

How AuthKit stops someone who registers an account in another person's address from keeping a way
into it once that person arrives.

## The attack

An attacker registers `ama@example.com` with a password they know and never verifies it. Later
Ama, who owns the address, gets in: by resetting the password, by signing in with an emailed code,
or by signing in with a provider that confirms her address. If anything the attacker set up
survives that moment, the attacker shares the account. Three things could have survived:

- the password the attacker chose, when the provider sign-in linked to the existing account;
- a way in the attacker added first, such as a passkey or a linked GitHub account, which a reset
  did not touch;
- a second factor the attacker enrolled, which would then challenge Ama with a code only the
  attacker can produce.

This is the attack class Sudhodanan and Paverd describe in *Pre-hijacked accounts* (USENIX
Security 2022).

## What AuthKit does

### The first proof of the mailbox claims the account

Until the address is proven, nothing on the account can be attributed to its owner. The first
message only the owner can answer changes that:

| Proof | Where |
|---|---|
| A password reset link | `Actions\ResetUserPassword` |
| An emailed sign-in code | `Actions\CompletePasswordlessLogin` (an SMS code proves a number the registrant chose, so it claims nothing) |
| A provider that verified the address | authkit-social-login, when it matches the address to an existing account |

At that moment `Actions\ClaimAccount` removes everything that predates it, in one transaction with
the account row locked:

- the password, replaced with one nobody knows (a reset then writes the one just chosen);
- the remember token, every issued token (Sanctum's, and Passport's through the token issuer
  registry), every browser session and its session-lock state;
- passkeys, and the second factor with its recovery codes;
- a pending email change, outstanding one-time codes, and the sign-in history suspicious-login
  keeps, which would otherwise count the registrant's devices as known.

It then marks the address verified and dispatches `Illuminate\Auth\Events\Verified`, as the
framework's own verification route does. An account whose address is already verified is not
touched.

### No new way in before the address is proven

An account whose address is unverified cannot gain a way into it:

| Attempt | Answer |
|---|---|
| Two-factor enrolment (`TwoFactorAuthentication::beginTotp()`, `beginChannel()`) | `403` |
| Passkey registration (the `Passkey` model refuses to be created; the API options endpoint refuses first) | `403` |
| Starting a provider link (`IdentityLinking::issueIntent()`) | `IdentityLinkFailure::EmailUnverified` |

The `403` is the one Laravel's own `verified` middleware gives, for the same reason: the account is
real and signed in, and the one thing it lacks is a proven address.

## What it needs from the application

With two provider models over one row, such as `User` and `authkit-oauth`'s `PassportUser`, it is
enough that one implements the contract: the gate reads it for both
([Passkeys](passkeys.md#two-models-over-one-row)). Laravel's own `verified` middleware still reads
only the signed-in class.

The user model must implement `Illuminate\Contracts\Auth\MustVerifyEmail`. That is how an
application tells Laravel it verifies addresses, and `Support\EmailVerification` asks exactly what
`EnsureEmailIsVerified` asks. A model without the contract has no proven addresses and no unproven
ones, so none of the above applies to it and it behaves as before. Such an application should not
match provider sign-ins to existing accounts by email; see authkit-social-login's linking settings.

## Events

| Event | Payload | When |
|---|---|---|
| `AccountClaimed` | `userType`, `userId`, `proof` (`password_reset`, `one_time_code`, `identity_provider`) | Inside the claim's transaction, after AuthKit's own cleanup |
| `Illuminate\Auth\Events\Verified` | the user | After the claim commits |

`AccountClaimed` is synchronous and runs while the row is locked. A package or application that
stores another way into an account removes it in a listener, as authkit-social-login does with
linked identities. A listener that throws rolls the claim back, so the sign-in that triggered it
fails rather than leaving the account half claimed.

```php
use Illuminate\Support\Facades\Event;
use Simtabi\Laranail\AuthKit\Events\AccountClaimed;

Event::listen(AccountClaimed::class, function (AccountClaimed $event): void {
    ApiKey::query()
        ->where('owner_type', $event->userType)
        ->where('owner_id', $event->userId)
        ->delete();
});
```

To change what a claim removes, bind your own `Contracts\ClaimAccountInterface`; see
[extending](extending.md).

---

[← Docs index](../README.md#documentation)
