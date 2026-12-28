<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Support;

use Illuminate\Support\Facades\Route;

/**
 * Mounts Fortify's own root routes on demand for tests that exercise AuthKit's bindings into
 * Fortify's browser controllers.
 *
 * The core calls `Fortify::ignoreRoutes()` so a core-only install exposes no Fortify web routes.
 * An application that wants them mounts them explicitly, as this stands in for.
 */
final class FortifyRoutes
{
    public static function mount(): void
    {
        Route::group([
            'namespace' => 'Laravel\Fortify\Http\Controllers',
            'domain'    => config('fortify.domain'),
            'prefix'    => config('fortify.prefix'),
        ], static function (): void {
            require dirname(__DIR__, 2) . '/vendor/laravel/fortify/routes/routes.php';
        });

        Route::getRoutes()->refreshNameLookups();
    }
}
