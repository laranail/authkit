<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Simtabi\Laranail\AuthKit\Support\PasswordConfirmationStamp;

/** On the `web` group: whatever confirms a password during a request, the guard it was on is kept. */
final readonly class StampPasswordConfirmation
{
    public function __construct(private PasswordConfirmationStamp $stamp) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        $before = $request->session()->get(PasswordConfirmationStamp::CONFIRMED_AT);
        $response = $next($request);
        $after = $request->session()->get(PasswordConfirmationStamp::CONFIRMED_AT);

        if ($after !== null && $after !== $before) {
            $this->stamp->record($request->session());
        }

        return $response;
    }
}
