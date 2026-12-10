<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Support\Collection;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\ListBrowserSessionsInterface;

class ListBrowserSessions implements ListBrowserSessionsInterface
{
    public function __construct(private readonly BrowserSessionsInterface $sessions) {}

    /** @return Collection<int, object{id: string, handle: string, ip_address: ?string, user_agent: ?string, last_activity: int, is_current_device: bool}> */
    public function execute(Authenticatable $user, ?string $currentSessionId = null): Collection
    {
        return $this->sessions->forUser(user: $user, currentSessionId: $currentSessionId);
    }
}
