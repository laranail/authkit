# Feature scope

AuthKit is pre-1.0. The core supplies authentication actions and a REST API; the preset, social
providers and OAuth server integration are separate packages.

| Capability | Current scope |
| --- | --- |
| Password login and registration | Web actions and REST controllers; configurable identifiers and throttling. |
| Password reset and change | Fortify-backed validation; laranail/password is integrated behind two switches. Opt-in Unicode (NFKC) normalisation of every password authkit hashes and checks, and an opt-in forced change on evidence of compromise (a command, or a breached password at sign-in) behind a publish-only migration and a middleware. See [passwords](passwords.md). |
| Email verification | Verification notifications and signed-link completion. |
| Profile email change | Keeps the current address active until an expiring, single-use proof sent to the new address succeeds; authenticated API and shared service are available. Preset form integration is separate. |
| Two-factor authentication | Three methods, one active per account: `totp` (an authenticator app), `email` and `sms` (a code the server issues and a channel delivers). Opt-in enrolment and challenge flows; a recovery code completes any method's challenge, and the 21-character alphanumeric codes are single-use. Email and SMS enrolment are off by default, and no SMS channel ships. See [two-factor authentication](two-factor-authentication.md). |
| Passkeys | Browser/session ceremonies; no token API for passkey registration or authentication. |
| Account lockout | Durable account lockout across login surfaces, on by default at 100 consecutive failures (NIST SP 800-63B-4's ceiling), with configurable threshold, duration and explicit clearing; request throttling remains separate. See [account lockout](account-lockout.md). |
| Suspicious login detection | Opt-in risk scoring of each successful sign-in against the account's own history, with an event and an optional email. Stores keyed digests only, and ships no geolocation or address-reputation driver, so the sign-in path makes no network call. See [suspicious login detection](suspicious-login.md). |
| Route authorization | Laravel's `can:` middleware is the supported idiom. AuthKit adds `laranail-authkit-can` only for the multi-guard case `can:` cannot express, where the ability must be checked against a named guard rather than the default one. See [route authorization](route-authorization.md). |
| Pre-registered accounts | The first proof of an unverified account's mailbox (a reset link, an emailed sign-in code, a provider that verified the address) removes every way into it that its registrant could have added, and no way in can be added before the address is verified. Needs the user model to implement `MustVerifyEmail`. See [pre-registered accounts](pre-registered-accounts.md). |
| Registration policy | One answer, `RegistrationPolicyInterface`, for every path that creates an account: the password form and the API ask for `password`, a provider's first sign-in asks for `provider`. Closing registration closes both, or each on its own. See [registration](registration.md#who-may-register). |
| Disabled accounts | Opt-in: name the user attribute that marks a disabled account, or bind `AccountStatusInterface`. Refused where every credential is minted, and on each request for credentials it already holds, without revoking them. See [disabled accounts](disabled-accounts.md). |
| Account deletion | Authenticated, password-confirmed API deletion and core authentication cleanup, with hooks for application/optional-package data; see [account deletion](account-deletion.md). |
| One-time codes | A code the server issues and a channel delivers, stored as an HMAC keyed with `APP_KEY`, expiring, with a bounded attempt budget. The core ships the store, the delivery contract and a mail channel; an SMS channel is the application's to register. A code is bound to one account, one step and one method, so it cannot be presented at another. See [one-time codes](one-time-codes.md). |
| Passwordless sign-in by one-time code | Opt-in, off by default. A code sent to a registered address or number exchanges for a bearer token. It never satisfies a second factor: an account with an enrolled factor still completes its 2FA challenge. Responses do not disclose whether an identifier is registered, and no account is created on first use. See [sign in with a one-time code](passwordless-login.md). |
| Magic links | Still deferred from 1.0. Passwordless sign-in ships as a code the user types, not a clickable link. A link is forwardable, is prefetched by mail clients and link scanners, and puts the credential in browser history and the `Referer` header; a link flow needs its own single-use signed-URL design. |
| Audit extension | Public lifecycle events, container contracts and Laravel/Fortify events; see [Events](events.md). |

`authkit-sso` (OpenID Connect and SAML 2.0), `authkit-ldap` and `authkit-tenancy` are separate
packages. Installing this core does not add them, and none of them has a tagged release of these
features yet. Each package's documentation lists what it does not do.

See [Security](security.md), [API routes](api-routes.md), and [Actions](actions.md) before extending
a flow. The [demo app](https://github.com/laranail/demo-apps-authkit) integrates the four packages.

---

[← Docs index](../README.md#documentation)
