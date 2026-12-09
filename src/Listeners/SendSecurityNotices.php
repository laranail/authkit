<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Listeners;

use Laravel\Passkeys\Events\PasskeyDeleted;
use Laravel\Passkeys\Events\PasskeyRegistered;
use Simtabi\Laranail\AuthKit\Enums\SecurityChange;
use Simtabi\Laranail\AuthKit\Events\PasswordUpdated;
use Illuminate\Contracts\Events\Dispatcher as Events;
use Simtabi\Laranail\AuthKit\Events\RecoveryCodeUsed;
use Simtabi\Laranail\AuthKit\Events\TwoFactorEnabled;
use Simtabi\Laranail\AuthKit\Events\TwoFactorDisabled;
use Simtabi\Laranail\AuthKit\Events\RecoveryCodesRegenerated;
use Simtabi\Laranail\AuthKit\Contracts\SecurityNoticesInterface;

/**
 * Turns the events that change how an account signs in into notices to its holder.
 *
 * An email change is not here: its notice goes to the previous address, which no event carries,
 * so `EmailChange::confirm()` sends it itself.
 */
final readonly class SendSecurityNotices
{
    public function __construct(private SecurityNoticesInterface $notices) {}

    /** @return array<class-string, string> */
    public function subscribe(Events $events): array
    {
        return [
            PasswordUpdated::class          => 'passwordUpdated',
            TwoFactorEnabled::class         => 'twoFactorEnabled',
            TwoFactorDisabled::class        => 'twoFactorDisabled',
            RecoveryCodesRegenerated::class => 'recoveryCodesRegenerated',
            RecoveryCodeUsed::class         => 'recoveryCodeUsed',
            PasskeyRegistered::class        => 'passkeyRegistered',
            PasskeyDeleted::class           => 'passkeyDeleted',
        ];
    }

    public function passwordUpdated(PasswordUpdated $event): void
    {
        $this->notify($event->userType, $event->userId, $event->operation === 'reset'
            ? SecurityChange::PASSWORD_RESET
            : SecurityChange::PASSWORD_CHANGED);
    }

    public function twoFactorEnabled(TwoFactorEnabled $event): void
    {
        $this->notify($event->userType, $event->userId, SecurityChange::TWO_FACTOR_ENABLED);
    }

    public function twoFactorDisabled(TwoFactorDisabled $event): void
    {
        $this->notify($event->userType, $event->userId, SecurityChange::TWO_FACTOR_DISABLED);
    }

    public function recoveryCodesRegenerated(RecoveryCodesRegenerated $event): void
    {
        $this->notify($event->userType, $event->userId, SecurityChange::RECOVERY_CODES_REGENERATED);
    }

    public function recoveryCodeUsed(RecoveryCodeUsed $event): void
    {
        $this->notify($event->userType, $event->userId, SecurityChange::RECOVERY_CODE_USED);
    }

    public function passkeyRegistered(PasskeyRegistered $event): void
    {
        $this->notices->send($event->user, SecurityChange::PASSKEY_ADDED);
    }

    public function passkeyDeleted(PasskeyDeleted $event): void
    {
        $this->notices->send($event->user, SecurityChange::PASSKEY_REMOVED);
    }

    private function notify(string $userType, string $userId, SecurityChange $change): void
    {
        $account = $this->notices->account($userType, $userId);

        if ($account !== null) {
            $this->notices->send($account, $change);
        }
    }
}
