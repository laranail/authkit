<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Notifications;

use Illuminate\Notifications\Notification;
use Illuminate\Notifications\Messages\MailMessage;

final class SuspiciousLoginAlert extends Notification
{
    /** @param list<string> $reasons */
    public function __construct(public readonly array $reasons) {}

    /**
     * @return array<int, string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $message = (new MailMessage)
            ->subject(__('laranail/authkit::messages.login_risk_subject'))
            ->line(__('laranail/authkit::messages.login_risk_intro'));

        // The reasons are named, never the address or the client string: the package holds only
        // digests of those, and a notification is the last place to start disclosing them.
        foreach ($this->reasons as $reason) {
            $message->line(__('laranail/authkit::messages.login_risk_reason_' . $reason));
        }

        return $message->line(__('laranail/authkit::messages.login_risk_outro'));
    }
}
