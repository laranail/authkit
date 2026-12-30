# Password reset

Auth Kit delegates reset behavior to Laravel Fortify while exposing actions and abstract controllers for a headless application.

Enable password resets by retaining `reset-passwords` in `laranail.authkit.fortify.features`. Use `AbstractPasswordResetLinkController` to request a reset link and `AbstractNewPasswordController` to accept a reset token and new password. The application must configure mail delivery so users can receive reset links.

`ResetUserPassword` implements Fortify's `ResetsUserPasswords` contract. It validates a confirmed password with Laravel's default password rules, hashes it, clears the remember token, revokes personal access tokens when the model exposes a `tokens()` relation, and ends existing browser sessions on every configured session guard (deleting their session rows on the database driver and refusing their stored password hash on every driver). Use it through Fortify's reset-token flow or when an application-owned endpoint has already validated the reset token; do not accept a raw reset request without Laravel's broker validation.

On an account whose user model implements `MustVerifyEmail` and whose address is still unverified, a reset is the first proof of the mailbox: before the new password is written, every way into the account its registrant could have added is removed and the address is marked verified. See [pre-registered accounts](pre-registered-accounts.md).

Retaining or removing `reset-passwords` in `laranail.authkit.fortify.features` enables or disables this Fortify capability. Ensure application routes and UI do not expose a flow that has been disabled.

---

[← Docs index](../README.md#documentation)
