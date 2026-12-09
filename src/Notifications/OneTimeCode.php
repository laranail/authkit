<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Notifications;

use SensitiveParameter;
use Illuminate\Notifications\Notification;
use Illuminate\Notifications\Messages\MailMessage;

/**
 * Carries a one-time code to its destination.
 *
 * The purpose is not named in the message and neither is the account. A code sent to an address is
 * read by whoever holds that mailbox, which during a passwordless sign-in is not yet known to be
 * the account holder, so the message says what to do with the code and nothing about who asked.
 */
final class OneTimeCode extends Notification
{
    public function __construct(
        #[SensitiveParameter]
        public readonly string $code,
        public readonly int $expiresInMinutes,
    ) {}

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
            ->subject(__('laranail/authkit::messages.one_time_code_subject'))
            ->line(__('laranail/authkit::messages.one_time_code_intro'))
            ->line($this->code)
            ->line(__('laranail/authkit::messages.one_time_code_expiry', ['minutes' => $this->expiresInMinutes]))
            ->line(__('laranail/authkit::messages.one_time_code_outro'));
    }
}
