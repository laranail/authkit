<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Validation\Rule;
use Illuminate\Contracts\Events\Dispatcher;
use Simtabi\Laranail\AuthKit\Support\Signup;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Auth\Access\AuthorizationException;
use Simtabi\Laranail\AuthKit\Events\UserRegistered;
use Simtabi\Laranail\AuthKit\Enums\RegistrationPath;
use Simtabi\Laranail\AuthKit\Support\UserModelResolver;
use Simtabi\Laranail\AuthKit\Http\Requests\RegisterRequest;
use Simtabi\Laranail\AuthKit\Services\UserProvisioningService;
use Simtabi\Laranail\AuthKit\Contracts\UserValidationInterface;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;
use Simtabi\Laranail\AuthKit\Contracts\RegistrationPolicyInterface;
use Laravel\Fortify\Contracts\CreatesNewUsers as FortifyCreateNewUser;

class CreateNewUser implements FortifyCreateNewUser
{
    public function __construct(
        private UserProvisioningService $provisioning,
        private UserValidationInterface $validation,
        private Dispatcher $events,
        private RegistrationPolicyInterface $registration,
        private ChosenPasswordsInterface $chosenPasswords,
        private Signup $signup,
    ) {}

    /**
     * @param array<string, mixed> $input The registration payload, already validated by Fortify.
     */
    public function create(array $input): Authenticatable
    {
        $model = UserModelResolver::resolve();

        // Normalise before validating, not after. The address was validated as typed and then
        // stored lowercased, so registering ADA@example.com against an existing ada@example.com
        // passed the unique rule -- no row matched that exact casing -- and then hit the database
        // constraint. The user saw a 500 from a PDOException where they should have seen "this
        // email is already taken".
        if (isset($input['email']) && is_string($input['email'])) {
            $input['email'] = $this->provisioning->normaliseEmail($input['email']);
        }

        // Asked before validation, so a closed registration says so rather than listing the
        // fields of a form that cannot succeed. 403, not 422: nothing the caller types will help.
        $email = isset($input['email']) && is_string($input['email']) ? $input['email'] : null;
        if (! $this->registration->allows(RegistrationPath::Password, $email)) {
            throw new AuthorizationException(__('laranail/authkit::messages.registration_closed'));
        }

        $this->validation->validate(
            input: $input,
            rules: RegisterRequest::rulesFor(),
        );

        // The account and whatever the application does with it stand or fall together.
        $user = $model::query()->getConnection()->transaction(function () use ($input): Authenticatable {
            $user = $this->provisioning->create(attributes: [
                'name'     => isset($input['name']) && is_string($input['name']) ? $input['name'] : '',
                'email'    => $input['email'],
                'password' => $input['password'],
            ], extra: $this->signup->stored($input));

            $this->signup->runAfter($user, $input);

            return $user;
        });

        $this->chosenPasswords->record($user);

        $this->events->dispatch(new UserRegistered($user::class, (string) $user->getAuthIdentifier()));

        return $user;
    }
}
