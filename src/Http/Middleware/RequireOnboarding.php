<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Contracts\Config\Repository;
use Symfony\Component\HttpFoundation\Response;
use Simtabi\Laranail\AuthKit\Support\Onboarding;

/** Sends an account with a required step left to that step. Put it after `auth`. */
final class RequireOnboarding
{
    public const string ALIAS = 'laranail-authkit-onboarded';

    public function __construct(private readonly Onboarding $onboarding, private readonly Repository $config) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if ($user === null || ($step = $this->onboarding->pending($user)) === null) {
            return $next($request);
        }

        $url = $step->pageUrl() ?? url(str_replace('{step}', $step->name, (string) $this->config->get('laranail.authkit.onboarding.path')));

        // The step's own page must stay reachable, whatever else carries this middleware.
        if ($request->url() === url($url)) {
            return $next($request);
        }

        if ($request->expectsJson()) {
            return response()->json(['message' => __('laranail/authkit::messages.onboarding_required'), 'step' => $step->name], 403);
        }

        return redirect()->to($url);
    }
}
