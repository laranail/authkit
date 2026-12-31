<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Middleware;

use Illuminate\Auth\Middleware\RequirePassword;
use Illuminate\Contracts\Routing\ResponseFactory;
use Illuminate\Contracts\Routing\UrlGenerator;
use Simtabi\Laranail\AuthKit\Support\PasswordConfirmationStamp;

/** Laravel's `password.confirm`, refusing a confirmation another guard or account gave. */
class RequireOwnPasswordConfirmation extends RequirePassword
{
    public function __construct(
        ResponseFactory $responseFactory,
        UrlGenerator $urlGenerator,
        private readonly PasswordConfirmationStamp $stamp,
        ?int $passwordTimeout = null,
    ) {
        parent::__construct($responseFactory, $urlGenerator, $passwordTimeout);
    }

    protected function shouldConfirmPassword($request, $passwordTimeoutSeconds = null)
    {
        return parent::shouldConfirmPassword($request, $passwordTimeoutSeconds)
            || ! $this->stamp->counts($request->session());
    }
}
