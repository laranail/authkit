<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository as Config;

/**
 * Which guard the current request is using.
 *
 * The `auth:<guard>` middleware makes its guard the default, so the default is the answer when it
 * is a session guard holding the account. It is not for a `sanctum` SPA request, which was signed
 * in on a session guard: that guard is the one whose state the browser holds.
 */
final readonly class CurrentGuard
{
    public function __construct(
        private SessionGuards $guards,
        private AccountKey $accounts,
        private Config $config,
    ) {}

    public function name(): string
    {
        return (string) $this->config->get('auth.defaults.guard', 'web');
    }

    /** The session guard holding this account: the request's own first. Null when none does. */
    public function sessionGuardFor(Authenticatable $user): ?string
    {
        $guards = $this->guards->all();
        $current = $this->name();

        if (isset($guards[$current])) {
            $guards = [$current => $guards[$current], ...$guards];
        }

        foreach ($guards as $name => $guard) {
            $held = $guard->user();

            if ($held !== null && $this->accounts->for($held, $name) === $this->accounts->for($user, $name)) {
                return $name;
            }
        }

        return null;
    }
}
