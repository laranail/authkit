# Route authorization

**Use Laravel's own `can:` middleware.** It ships with the framework, it is the idiom the Laravel
documentation teaches, and AuthKit adds nothing to it:

```php
Route::patch('/posts/{post}', [PostController::class, 'update'])
    ->middleware(['auth', 'can:update,post']);
```

`Illuminate\Auth\Middleware\Authorize` takes several bound models, accepts a fully-qualified class
name for abilities that take no instance, accepts an enum ability, and offers
`Authorize::using($ability, ...$models)` for a typed reference instead of a string. AuthKit does
not wrap it, replace it, or re-export it.

This page is about the one case it cannot express.

## The multi-guard gap

`can:` asks the Gate, and the Gate resolves its user from the **default** guard. In a single-guard
application that is always the right user.

In a multi-guard application it is the right user only because something earlier made it so.
`Illuminate\Auth\Middleware\Authenticate::authenticate()` ends with
`return $this->auth->shouldUse($guard)` — so `auth:admin` promotes `admin` to the default guard for
the rest of the request, and the `can:` after it reads the admin user. Pair them and everything is
correct.

Break the pairing and nothing errors. Reorder the stack, authorize a route that authenticates some
other way, or write `can:` on its own, and the ability is evaluated against whichever user the
default guard resolves — a different person, or a person who was never authenticated for this
area at all.

This is not a defect in `can:`; it is documented behaviour, and it is why naming the guard has to
be possible.

## `laranail-authkit-can`

```php
Route::patch('/admin/users/{user}', [AdminUserController::class, 'update'])
    ->middleware('laranail-authkit-can:admin,update,user');
```

Parameters are `<guard>,<ability>[,<model>...]` — the guard first, so the model arguments keep
`can:`'s own trailing shape. The alias is also available as
`AuthKitServiceProvider::AUTHORIZE_MIDDLEWARE`.

It resolves the user from the guard you named, authorizes with `Gate::forUser($user)`, and fails
closed: no user on *that* guard is an authentication failure, whatever another guard is holding.

Both outcomes are the framework's own exceptions — `AuthenticationException` and
`AuthorizationException` — so a browser gets the redirect and an API client the JSON your
application has already configured. The middleware ships no response handling of its own, and
there is nothing to publish or override to change the shape of a 403.

The behaviour is pinned by `tests/Feature/AuthorizeForGuardTest.php`, which runs the same gate,
user and route stack through both middlewares and asserts that `can:` admits a request authorized
on the wrong guard while this one refuses it.

## Model arguments

A model argument is whatever `$request->route()` holds when the middleware runs. Two things must
be true for that to be a model rather than the raw key:

1. `SubstituteBindings` must already have run. It does inside the `web` group.
2. **The route's action must type-hint the parameter**, because implicit binding resolves from the
   action's signature. Measured 2026-11-30: with `Route::get('/things/{user}', fn () => ...)` the
   parameter is still a `string` inside the handler even with `SubstituteBindings` on the route;
   add the `User $user` hint and it is a model.

An ability that takes no instance sidesteps both. Pass a class name and nothing needs binding:

```php
Route::post('/admin/users')
    ->middleware('laranail-authkit-can:admin,create,App\Models\User');
```

## Why the alias uses hyphens

`laranail-authkit-can`, not `laranail::authkit.can`. Laravel takes middleware parameters with
`explode(':', $name, 2)`, the way `throttle:60,1` does, so an alias containing `::` is looked up as
the middleware `laranail` with the parameter `:authkit-can` and is never found. The separator
differs per registry across the laranail family for exactly these mechanical reasons.

---

[← Docs index](../README.md#documentation)
