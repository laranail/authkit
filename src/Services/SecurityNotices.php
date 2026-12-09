<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Throwable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Simtabi\Laranail\AuthKit\Enums\SecurityChange;
use Illuminate\Contracts\Config\Repository as Config;
use Simtabi\Laranail\AuthKit\Contracts\SecurityNoticesInterface;
use Simtabi\Laranail\AuthKit\Notifications\AccountSecurityChanged;
use Illuminate\Contracts\Notifications\Dispatcher as Notifications;

/**
 * Sends the notice for a security change, on by default.
 *
 * A notice is a consequence of a change that has already been made, never a condition of it. A
 * mail transport that fails is reported to the application's exception handler and the change
 * stands: failing the request would tell someone whose password did change that it had not.
 */
final readonly class SecurityNotices implements SecurityNoticesInterface
{
    public function __construct(
        private Config $config,
        private Notifications $notifications,
        private ExceptionHandler $exceptions,
    ) {}

    public function send(object $notifiable, SecurityChange $change): void
    {
        if (! (bool) $this->config->get('laranail.authkit.security_notices.enabled', true)) {
            return;
        }

        // A user model without the Notifiable trait cannot be routed to. Skip it, as the
        // suspicious-login alert does, rather than fail a change that has already happened.
        if (! method_exists($notifiable, 'routeNotificationFor')) {
            return;
        }

        try {
            $this->notifications->send([$notifiable], new AccountSecurityChanged($change));
        } catch (Throwable $exception) {
            $this->exceptions->report($exception);
        }
    }

    /** The account an authkit event names, or null when it is not an Eloquent model or is gone. */
    public function account(string $userType, string $userId): ?Model
    {
        if (! is_a($userType, Model::class, true)) {
            return null;
        }

        return $userType::query()->find($userId);
    }
}
