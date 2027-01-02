<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Jobs;

use SensitiveParameter;
use Illuminate\Bus\Queueable;
use Illuminate\Queue\SerializesModels;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Support\Traits\Localizable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Actions\SendTwoFactorCode;

/**
 * Sends an already minted code from a queue worker, so the request that asked for it answers in the
 * same time whether or not anything is sent.
 *
 * Encrypted because it carries the code and its destination. Tried once: a failed transport drops
 * the code, so a retry would deliver one that no longer verifies.
 */
final class DeliverOneTimeCode implements ShouldBeEncrypted, ShouldQueue
{
    use InteractsWithQueue;
    use Localizable;
    use Queueable;
    use SerializesModels;

    public int $tries = 1;

    public function __construct(
        public Authenticatable $user,
        public readonly TwoFactorMethod $method,
        public readonly OneTimeCodePurpose $purpose,
        public readonly string $destination,
        #[SensitiveParameter]
        public readonly string $code,
        public readonly string $identifier,
        public readonly string $language,
    ) {}

    public function handle(SendTwoFactorCode $sender): void
    {
        $this->withLocale($this->language, fn () => $sender->deliver(
            $this->user,
            $this->method,
            $this->purpose,
            $this->destination,
            $this->code,
            $this->identifier,
        ));
    }
}
