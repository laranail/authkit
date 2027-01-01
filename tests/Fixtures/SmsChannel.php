<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Fixtures;

use SensitiveParameter;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelInterface;

final class SmsChannel implements OneTimeCodeChannelInterface
{
    public function send(Authenticatable $user, string $destination, #[SensitiveParameter] string $code, int $expiresInMinutes, OneTimeCodePurpose $purpose): void {}
}
