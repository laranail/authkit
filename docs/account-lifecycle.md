# Sign-up, onboarding and account data

How to ask more at sign-up, walk a new account through setup, and give people their data or their
account back.

## Sign-up questions

Sign-up takes a name, an address and a password. Declare anything else in a service provider's
`register()`:

```php
AuthKit::configure()->signup(function (Signup $signup): void {
    $signup->field('company', ['required', 'string', 'max:100'])
        ->field('terms', ['accepted'], 'I accept the terms', 'checkbox', store: false)
        ->after(fn (User $user, array $answers) => Workspace::createFor($user, $answers));
});
```

A stored field is written to the column of the same name. The account and the `after` hooks share
one transaction.

## Onboarding

A step is done when your own data says so. Give it either a page of yours or fields and a `save`:

```php
AuthKit::configure()->onboarding(function (Onboarding $onboarding): void {
    $onboarding->step('profile')
        ->completedWhen(fn (User $user) => filled($user->phone))
        ->field('phone', ['required', 'string', 'max:30'])
        ->save(fn (User $user, array $data) => $user->update($data));

    $onboarding->step('workspace')->url('/workspaces/create')
        ->completedWhen(fn (User $user) => $user->workspaces()->exists())
        ->optional();
});
```

Put `laranail-authkit-onboarded` after `auth` on the routes that need a finished account. A browser
is sent to the first required step left; a JSON request is answered 403 with the step's name.
`laranail/authkit-preset` draws the form for a step with fields.

## Data export

```php
AuthKit::configure()->exportData('orders', fn (User $user) => $user->orders()->get()->toArray());

$data = app(AccountData::class)->for($user);
```

The `account` section is built in and leaves credential columns out. Return only that account's own
records from your sections.

## Closing an account

See [account deletion](account-deletion.md). Clean up your own records by listening to
`AccountDeleting`, which runs inside the deleting transaction.

---

[← Docs index](../README.md#documentation)
