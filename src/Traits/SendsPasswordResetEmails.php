<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Traits;

use Illuminate\Http\Request;
use Illuminate\Auth\Passwords\PasswordBroker;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Support\EmailVerification;
use Illuminate\Contracts\Auth\PasswordBroker as PasswordBrokerContract;

/**
 * For an application's **own** forgot-password controller: refuse a reset link until the address is
 * proven, and send a verification link instead.
 *
 * Why refusing is right: a reset link is a way into the account, and until the address is proven
 * nobody has shown that the person reading that mailbox is the person who registered it. This is
 * the same rule `Support\EmailVerification::assertVerified()` applies to every other new way in,
 * and the same one `Actions\ClaimAccount` acts on when the mailbox's owner finally arrives.
 *
 * Composes no framework trait, for the reason `Traits\AuthenticatesUsers` states, so the two
 * methods the host used to inherit -- the address validation and the broker lookup -- are declared
 * here and below.
 *
 * **It always answers the same way.** A refused reset and a sent reset both return the host's
 * success response, and only the mail differs: a different message, or a different status code,
 * would tell an unauthenticated caller which addresses are registered but unverified. That is the
 * one behaviour that differs from the code this replaces, which raised a validation error naming
 * the address's state.
 */
trait SendsPasswordResetEmails
{
    /**
     * @throws ValidationException
     */
    public function sendResetLinkEmail(Request $request): mixed
    {
        $this->validateEmail($request);

        $user = $this->broker()->getUser($request->only('email'));

        if (EmailVerification::pending($user)) {
            // A proof first. The account implements MustVerifyEmail, which is what pending()
            // reads, so the method is there.
            $user->sendEmailVerificationNotification();

            // Deliberately the sent response: see the class docblock. A reader who cannot find a
            // reset mail has a verification mail in the same inbox, which is the next step anyway.
            return $this->sendResetLinkResponse($request, PasswordBroker::RESET_LINK_SENT);
        }

        $response = $this->broker()->sendResetLink($request->only('email'));

        return $response === PasswordBroker::RESET_LINK_SENT
            ? $this->sendResetLinkResponse($request, $response)
            : $this->sendResetLinkFailedResponse($request, $response);
    }

    /** The host controller's broker, as its own `broker()` already returns. */
    abstract protected function broker(): PasswordBrokerContract;

    /** The host's response once a link has been sent, or once one has deliberately not been. */
    abstract protected function sendResetLinkResponse(Request $request, string $response): mixed;

    /** The host's response for a broker failure, such as a throttled request. */
    abstract protected function sendResetLinkFailedResponse(Request $request, string $response): mixed;

    /**
     * @throws ValidationException
     */
    protected function validateEmail(Request $request): void
    {
        $request->validate(['email' => ['required', 'email']]);
    }
}
