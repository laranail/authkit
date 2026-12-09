<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Illuminate\Support\Str;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Auth\Authenticatable;
use Laravel\Fortify\Contracts\UpdatesUserProfileInformation;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Contracts\UserValidationInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\UpdateProfileInformationRequest;

class UpdateUserProfileInformation implements UpdatesUserProfileInformation
{
    public function __construct(
        private UserValidationInterface $validation,
        private EmailChangeInterface $emailChange,
        private \Illuminate\Contracts\Events\Dispatcher $events,
    ) {}

    /**
     * @param Authenticatable&Model $user Untyped in Fortify's contract, so a native type here would
     *                                    break it. The intersection is what the body needs: getAuthIdentifier() from the contract,
     *                                    forceFill() and getKey() from the model.
     * @param array<string, mixed> $input
     */
    public function update($user, array $input): void
    {
        // Normalised before validating for the same reason as registration: a differently-cased
        // address is the same address, and comparing it as typed lets a duplicate through.
        if (isset($input['email']) && is_string($input['email'])) {
            $input['email'] = Str::lower(value: $input['email']);
        }

        $this->validation->validate(
            input: $input,
            rules: UpdateProfileInformationRequest::rulesFor(
                table: $user->getTable(),
                ignoreId: $user->getKey(),
            ),
            errorBag: 'updateProfileInformation',
        );

        if ($input['email'] !== $user->getAttribute('email')) {
            try {
                $this->emailChange->request($user, $input['email']);
            } catch (\Illuminate\Validation\ValidationException $exception) {
                $exception->errorBag('updateProfileInformation');
                throw $exception;
            }
        }

        $user->forceFill(['name' => $input['name']])->save();
        $this->events->dispatch(new \Simtabi\Laranail\AuthKit\Events\ProfileUpdated($user::class, (string) $user->getAuthIdentifier()));
    }
}
