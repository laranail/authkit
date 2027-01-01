<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Fixtures;

use Closure;
use Illuminate\Support\ServiceProvider;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\AuthKitBuilder;

/** Stands for an application's own provider: it registers after the package's. */
final class ConfiguresAuthKitProvider extends ServiceProvider
{
    /** @var (Closure(AuthKitBuilder): void)|null */
    public static ?Closure $configure = null;

    public function register(): void
    {
        if (self::$configure !== null) {
            (self::$configure)(AuthKit::configure());
        }
    }
}
