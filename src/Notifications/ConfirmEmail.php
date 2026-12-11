<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Notifications;

use Illuminate\Notifications\Notification;
use Illuminate\Notifications\Messages\MailMessage;
use Simtabi\Laranail\AuthKit\Contracts\VerificationMailInterface;

/**
 * Ask the holder of an address to prove it.
 *
 * The signed verification URL is **passed in**, never built here. A notification that assembled a
 * path of its own (`register/confirm/<code>`) would need a second column to put in it and would
 * bypass the framework's signing and expiry; the URL an application gives this notification is the
 * one its own verification route accepts. `VerifyEmailChange` beside this file takes its URL the
 * same way, for the same reason.
 *
 * Not queued. Laravel's own `VerifyEmail` is not either: a proof the reader is waiting for is
 * worse delayed, and an application that wants it queued can replace the notification through
 * `VerifyEmail::toMailUsing()`.
 */
final class ConfirmEmail extends Notification implements VerificationMailInterface
{
    public function __construct(public readonly string $url) {}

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
            ->subject(__('laranail/authkit::messages.email_confirmation_subject'))
            ->line(__('laranail/authkit::messages.email_confirmation_intro'))
            ->line(__('laranail/authkit::messages.email_confirmation_body'))
            ->action(__('laranail/authkit::messages.email_confirmation_action'), $this->url)
            ->line(__('laranail/authkit::messages.email_confirmation_ignore'));
    }
}
