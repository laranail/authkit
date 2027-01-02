<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Throwable;
use Illuminate\Contracts\Config\Repository;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Illuminate\Contracts\Cache\Repository as Cache;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity;
use Simtabi\Laranail\AuthKit\Support\PasswordlessChallenge;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface;
use Simtabi\Laranail\AuthKit\Contracts\OneTimeCodeLimitsInterface;
use Simtabi\Laranail\AuthKit\Contracts\StartPasswordlessLoginInterface;

/**
 * Sends a sign-in code, and answers the same way whether or not the identifier is registered.
 *
 * **The non-disclosure is structural, not a wording choice**, which is what reconciles this with
 * the deliberate decision to leave `Api\CheckEmailExistsController` unrouted: an endpoint that
 * answers whether an address is registered is a decision the application makes in the open, not
 * something this flow leaks. Three things make it hold:
 *
 * - An unknown identifier still mints a **real code row**, under
 *   `OneTimeCodeIdentity::forUnknown()`, and a challenge token cached with `user_id: null` for the
 *   same lifetime. Without the row, "a code exists" is the oracle the uniform body was meant to
 *   close, one layer down; with it, verification runs the identical queries either way.
 * - Nothing is sent, and **no event is dispatched** for an unknown identifier. An
 *   `OneTimeCodeSent` with no user, or a rejection naming the identifier, would move the oracle
 *   into the application's audit log.
 * - A delivery failure for a *known* identifier is swallowed here for the same reason: reporting
 *   it would distinguish "registered but undeliverable" from "not registered". The application
 *   learns of it through `OneTimeCodeDeliveryFailed`.
 *
 * **The cost, stated because it is real**: a user who mistypes their address is told a code was
 * sent and waits for one that will never arrive. There is no server-side fix that keeps the
 * property -- the mitigations are client-side, and `docs/passwordless-login.md` lists them.
 *
 * There is no `disclose_unknown_identifier` switch. It would be a one-line way to undo this, and
 * the first support ticket would set it permanently.
 */
final class StartPasswordlessLogin implements StartPasswordlessLoginInterface
{
    public function __construct(
        private Repository $config,
        private Cache $cache,
        private OneTimeCodesInterface $codes,
        private OneTimeCodeIdentity $identity,
        private OneTimeCodeLimitsInterface $limits,
        private SendTwoFactorCode $sender,
        private AccountKey $accounts,
    ) {}

    public static function keyFor(string $token): string
    {
        return 'authkit:passwordless:' . hash('sha256', $token);
    }

    public function execute(string $identifier, string $channel): PasswordlessChallenge
    {
        $method = $channel === 'sms' ? TwoFactorMethod::SMS : TwoFactorMethod::EMAIL;
        $guard = (string) $this->config->get('laranail.authkit.guard', 'web');
        $user = $this->resolve($identifier);

        if ($user === null) {
            // The decoy. A real row under an identifier derived from what was submitted, so every
            // query at verification matches the registered path; `user_id: null` below is what
            // makes it unusable.
            $this->codes->generate($this->identity->forUnknown($identifier, OneTimeCodePurpose::Passwordless, $method));
        } else {
            $this->send($user, $method);
        }

        $token = bin2hex(random_bytes(32));
        $minutes = max(1, (int) $this->config->get('laranail.authkit.passwordless.challenge_expiration_minutes', 10));

        // The cache holds the code store's own identifier, not the submitted address: a cache dump
        // is then not a list of addresses that were probed.
        $this->cache->put(self::keyFor($token), [
            'user_id'    => $user?->getAuthIdentifier(),
            'guard'      => $guard,
            'identifier' => $user === null
                ? $this->identity->forUnknown($identifier, OneTimeCodePurpose::Passwordless, $method)
                : $this->identity->for($user, OneTimeCodePurpose::Passwordless, $method, $guard),
            'channel' => $method->value,
            // What an unregistered identifier's wrong codes are counted against, in place of the
            // account a registered one has. A keyed digest, never the address.
            'budget' => $user === null ? $this->accounts->forUnknownIdentifier($identifier, $guard) : null,
        ], now()->addMinutes($minutes));

        return new PasswordlessChallenge(
            challengeToken: $token,
            expiresIn: $minutes * 60,
            codeExpiresIn: (int) $this->config->get('laranail.authkit.one_time_codes.validity_minutes', 10) * 60,
            resendAvailableIn: (int) $this->config->get('laranail.authkit.one_time_code.resend_cooldown_seconds', 60),
        );
    }

    private function send(\Illuminate\Contracts\Auth\Authenticatable $user, TwoFactorMethod $method): void
    {
        try {
            $this->limits->assertCanSend($user, OneTimeCodePurpose::Passwordless);
            // Queued, because only a registered address is sent anything: a send made here would
            // answer later than the decoy branch does.
            (bool) $this->config->get('laranail.authkit.passwordless.queue_delivery', true)
                ? $this->sender->queue($user, $method, OneTimeCodePurpose::Passwordless)
                : $this->sender->execute($user, $method, OneTimeCodePurpose::Passwordless);
            $this->limits->recordSend($user, OneTimeCodePurpose::Passwordless);
        } catch (Throwable) {
            // Swallowed on purpose, and only here. Reporting a refusal or a transport failure would
            // separate "registered but undeliverable" from "not registered", which is the whole
            // property this action exists to hold. `OneTimeCodeDeliveryFailed` has already carried
            // the reason to the application's listeners.
        }
    }

    private function resolve(string $identifier): ?\Illuminate\Contracts\Auth\Authenticatable
    {
        $model = UserModelResolver::resolve((string) $this->config->get('laranail.authkit.guard', 'web'));
        $query = $model::query();

        foreach (AuthKit::loginIdentifiers() as $index => $column) {
            $index === 0
                ? $query->where($column, '=', $identifier)
                : $query->orWhere($column, '=', $identifier);
        }

        return $query->first();
    }
}
