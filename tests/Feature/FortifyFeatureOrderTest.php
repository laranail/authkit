<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Simtabi\Laranail\AuthKit\Tests\Support\FortifyRoutes;

/**
 * AuthKit decides which Fortify features are on, through `laranail.authkit.fortify.features`, and
 * turns Fortify's own views off. Fortify reads both in its `boot()` and immediately mounts its
 * routes when routing is enabled, so whichever provider boots first used to decide the
 * application's route set.
 *
 * Measured 2026-11-25, same code and config, provider order the only difference:
 *
 * | route            | Fortify first | AuthKit first |
 * |------------------|---------------|---------------|
 * | register         | exists        | absent        |
 * | two-factor.login | exists        | absent        |
 * | password.request | exists        | absent        |
 *
 * Writing the config at register time fixes it: every provider's `register()` runs before any
 * provider's `boot()`, so Fortify cannot read a stale value whatever the order. The core now also
 * calls `Fortify::ignoreRoutes()` there, so Fortify mounts nothing on a core-only install at all.
 * An application can still mount those routes explicitly, and then AuthKit's feature list is what
 * decides which of them exist.
 *
 * This file asserts the shipped order; `FortifyFeatureOrderReversedTest` asserts the other, with
 * the same expectations. They must agree.
 */
it('applies AuthKit\'s Fortify features and mounts none of Fortify\'s root routes, with Fortify registered first', function (): void {
    expect(config('fortify.features'))->not->toContain('registration')
        ->and(config('fortify.features'))->not->toContain('two-factor-authentication');

    expect(Route::has('login.store'))->toBeFalse('Fortify mounted its root sign-in route')
        ->and(Route::has('register'))->toBeFalse('Fortify mounted registration, which AuthKit does not declare')
        ->and(Route::has('two-factor.login'))->toBeFalse('Fortify mounted two-factor, which AuthKit does not declare');

    FortifyRoutes::mount();

    expect(Route::has('login.store'))->toBeTrue()
        ->and(Route::has('password.confirm.store'))->toBeTrue()
        ->and(Route::has('register'))->toBeFalse('An explicitly mounted Fortify route set included registration, which AuthKit does not declare')
        ->and(Route::has('two-factor.login'))->toBeFalse('An explicitly mounted Fortify route set included two-factor, which AuthKit does not declare');
});
