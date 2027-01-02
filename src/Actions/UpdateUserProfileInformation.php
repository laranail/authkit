<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use Carbon\CarbonImmutable;
use Illuminate\Support\Str;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Simtabi\Laranail\AuthKit\Events\ProfileUpdated;
use Simtabi\Laranail\AuthKit\Events\UsernameChanged;
use Laravel\Fortify\Contracts\UpdatesUserProfileInformation;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Contracts\UserValidationInterface;
use Simtabi\Laranail\AuthKit\Contracts\UsernameHistoryInterface;
use Simtabi\Laranail\AuthKit\Http\Requests\UpdateProfileInformationRequest;

class UpdateUserProfileInformation implements UpdatesUserProfileInformation
{
    public function __construct(
        private UserValidationInterface $validation,
        private EmailChangeInterface $emailChange,
        private Dispatcher $events,
        private UsernameHistoryInterface $usernames,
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

        // Normalised before validating too, and for the same reason: `@Ama` and `@ama` are one
        // handle, so comparing as typed would let a duplicate past uniqueness and past the reserve
        // window alike.
        if (isset($input['username']) && is_string($input['username'])) {
            $input['username'] = Str::lower(trim($input['username']));
        }

        $this->validation->validate(
            input: $input,
            rules: UpdateProfileInformationRequest::rulesFor(
                table: $user->getTable(),
                ignoreId: $user->getKey(),
                usernameHistory: $this->usernames->rule($user),
            ),
            errorBag: 'updateProfileInformation',
        );

        if ($input['email'] !== $user->getAttribute('email')) {
            try {
                $this->emailChange->request($user, $input['email']);
            } catch (ValidationException $exception) {
                $exception->errorBag('updateProfileInformation');
                throw $exception;
            }
        }

        $previousUsername = $user->getAttribute('username');
        $usernameChanges = array_key_exists('username', $input) && $input['username'] !== $previousUsername;

        if ($usernameChanges) {
            $this->assertUsernameMayChange($user);
        }

        $changedAt = CarbonImmutable::now();

        // One transaction, so a remembered handle and the column that replaced it cannot disagree:
        // the history row is what a reserve window reads, and a row written for a change that then
        // failed would reserve a handle nobody gave up.
        $user->getConnection()->transaction(function () use ($user, $input, $usernameChanges, $previousUsername, $changedAt): void {
            if ($usernameChanges && is_string($previousUsername) && trim($previousUsername) !== '') {
                $this->usernames->remember($user, $previousUsername);
            }

            $attributes = ['name' => $input['name']];

            if ($usernameChanges) {
                $attributes['username'] = $input['username'];

                // Only when the column is there. It comes from the publish-only username migration,
                // and a loaded model carries every column its table has, so this costs no query and
                // an application that has not published it is simply left without a cooldown.
                if (array_key_exists('username_set_at', $user->getAttributes())) {
                    $attributes['username_set_at'] = $changedAt;
                }
            }

            $user->forceFill($attributes)->save();
        });

        $this->events->dispatch(new ProfileUpdated($user::class, (string) $user->getAuthIdentifier()));

        if ($usernameChanges) {
            $this->events->dispatch(new UsernameChanged(
                $user::class,
                (string) $user->getAuthIdentifier(),
                $changedAt->toIso8601String(),
            ));
        }
    }

    /**
     * Refuse a change made sooner than `usernames.change_every_days` allows.
     *
     * A validation failure rather than an abort, in the same error bag as everything else here, so
     * a form shows it beside the field the reader just typed in.
     *
     * @throws ValidationException
     */
    private function assertUsernameMayChange(Authenticatable $user): void
    {
        $allowedAt = $this->usernames->changeAllowedAt($user);

        if ($allowedAt === null) {
            return;
        }

        throw ValidationException::withMessages([
            'username' => [__('laranail/authkit::messages.username_change_too_soon', [
                'date' => $allowedAt->diffForHumans(),
            ])],
        ])->errorBag('updateProfileInformation');
    }
}
