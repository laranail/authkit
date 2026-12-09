<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Notifications;

use Illuminate\Notifications\Notification;
use Illuminate\Notifications\Messages\MailMessage;
use Simtabi\Laranail\AuthKit\Enums\SecurityChange;

/**
 * Tells an account's holder that a way of signing in to it changed.
 *
 * It names what changed and nothing else: no address, no client and no code. A notice is read in
 * a mailbox the change may not be protecting any more, so it says only what the holder needs to
 * recognise the change, and what to do if it was not theirs.
 */
final class AccountSecurityChanged extends Notification
{
    public function __construct(public readonly SecurityChange $change) {}

    /**
     * @return array<int, string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject(__('laranail/authkit::messages.security_notice_subject'))
            ->line(__('laranail/authkit::messages.security_notice_' . $this->change->value))
            ->line(__('laranail/authkit::messages.security_notice_outro'));
    }
}
