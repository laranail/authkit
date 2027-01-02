<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Fixtures;

use Illuminate\Contracts\Auth\Authenticatable;
use SensitiveParameter;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeChannelInterface;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;

final class SmsChannel implements OneTimeCodeChannelInterface
{
    public function send(Authenticatable $user, string $destination, #[SensitiveParameter] string $code, int $expiresInMinutes, OneTimeCodePurpose $purpose): void {}
}
