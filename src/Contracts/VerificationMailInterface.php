<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use Illuminate\Notifications\Messages\MailMessage;

/**
 * The wording of the mail that asks somebody to prove an address.
 *
 * Named by `verification.notification` and applied with
 * `Illuminate\Auth\Notifications\VerifyEmail::toMailUsing()`, so an implementation receives the
 * **signed URL the framework built** and never assembles a path of its own.
 *
 * A contract rather than a base class to extend, and a contract that declares a constructor, which
 * is unusual enough to say why: this is a configurable class name, so an application supplies the
 * implementation, and the two things this package then does to it -- construct it with the URL and
 * ask it for a mail message -- are exactly what the contract declares. A class that cannot do both
 * is refused where the config is read, at boot, rather than failing when somebody is waiting for
 * the mail. It also means the wording need not be a notification at all: nothing here sends it
 * through the notification channel, so `Notifications\ConfirmEmail` extends `Notification` for an
 * application that wants to send it directly, not because this seam requires it.
 */
interface VerificationMailInterface
{
    public function __construct(string $url);

    public function toMail(object $notifiable): MailMessage;
}
