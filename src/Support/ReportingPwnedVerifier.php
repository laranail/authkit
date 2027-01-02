<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Exception;
use Psr\Log\LoggerInterface;
use Illuminate\Support\Collection;
use Illuminate\Support\Stringable;
use Illuminate\Http\Client\Factory;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Validation\NotPwnedVerifier;
use Illuminate\Contracts\Container\Container;
use Simtabi\Laranail\AuthKit\Events\BreachCheckUnavailable;

/**
 * Laravel's breach check, which fails open, made to say when it did.
 *
 * The answer is unchanged: an unanswered lookup still accepts the password, so an outage blocks no
 * sign-up. It is now logged as a warning and dispatched as {@see BreachCheckUnavailable}, for an
 * application to alert on. `passwords.report_breach_outage` set to `false` silences both.
 */
final class ReportingPwnedVerifier extends NotPwnedVerifier
{
    public function __construct(Factory $factory, private readonly Container $container)
    {
        parent::__construct($factory);
    }

    /**
     * @param string $hashPrefix
     *
     * @return Collection<int, non-falsy-string>
     */
    protected function search($hashPrefix)
    {
        $response = null;

        try {
            $response = $this->factory->withHeaders(['Add-Padding' => 'true'])
                ->timeout($this->timeout)
                ->get('https://api.pwnedpasswords.com/range/' . $hashPrefix);
        } catch (Exception $exception) {
            report($exception);
        }

        $answered = $response !== null && $response->successful();

        if (! $answered) {
            $this->announce($response?->status() ?? 0);
        }

        return new Stringable($answered ? $response->body() : '')
            ->trim()
            ->explode("\n")
            ->filter(static fn (string $line): bool => str_contains($line, ':'));
    }

    private function announce(int $status): void
    {
        if (! (bool) $this->container->make(Repository::class)->get('laranail.authkit.passwords.report_breach_outage', true)) {
            return;
        }

        $this->container->make(LoggerInterface::class)->warning(
            'The breached-password check did not answer; the password was accepted without it.',
            ['status' => $status],
        );

        $this->container->make(Dispatcher::class)->dispatch(new BreachCheckUnavailable($status));
    }
}
