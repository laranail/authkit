# Password updates

Retain `update-passwords` in `laranail.authkit.fortify.features` to enable authenticated password updates. `UpdateUserPassword` implements Fortify's `UpdatesUserPasswords` contract, requires the current password for the request’s active guard (the mount’s guard when more than one is configured), validates and hashes the replacement, clears the remember token, and asks all registered token issuers to revoke the user's tokens.

For the account whose password changed, the action also signs out every other browser on every configured session guard (not only the request's active guard, so a bearer-token API change works too) and rotates the remembered password hash, while keeping the browser that made the change signed in. On a non-database session driver the package's `web` middleware stack refuses those other sessions on their next request. It also cancels any pending verified email change. Invoke it only from an authenticated, CSRF-protected flow. Removing the feature prevents Auth Kit from enabling this Fortify capability; do not expose a corresponding application route or UI.

---

[← Docs index](../README.md#documentation)
