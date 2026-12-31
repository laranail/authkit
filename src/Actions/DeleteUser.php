<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Actions;

use RuntimeException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Illuminate\Contracts\Auth\CanResetPassword;
use Illuminate\Contracts\Translation\Translator;
use Simtabi\Laranail\AuthKit\Enums\TwoFactorMethod;
use Simtabi\Laranail\AuthKit\Events\AccountDeleted;
use Illuminate\Contracts\Auth\PasswordBrokerFactory;
use Simtabi\Laranail\AuthKit\Events\AccountDeleting;
use Simtabi\Laranail\AuthKit\Enums\OneTimeCodePurpose;
use Simtabi\Laranail\AuthKit\Contracts\DeleteUserInterface;
use Simtabi\Laranail\AuthKit\Contracts\EmailChangeInterface;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\TokenIssuerRegistryInterface;
use Illuminate\Auth\Passwords\PasswordBroker as ConcretePasswordBroker;

final class DeleteUser implements DeleteUserInterface
{
    public function __construct(
        private Hasher $hasher,
        private Repository $config,
        private Dispatcher $events,
        private Translator $translator,
        private PasswordBrokerFactory $passwords,
        private TokenIssuerRegistryInterface $issuers,
        private BrowserSessionsInterface $sessions,
        private EmailChangeInterface $emailChanges,
        private \Simtabi\Laranail\AuthKit\Contracts\AccountLockoutInterface $lockout,
        private \Simtabi\Laranail\AuthKit\Contracts\LoginRiskAssessorInterface $loginRisk,
        private \Simtabi\Laranail\AuthKit\Contracts\OneTimeCodesInterface $codes,
        private \Simtabi\Laranail\AuthKit\Services\OneTimeCodeIdentity $identity,
        private \Simtabi\Laranail\AuthKit\Contracts\SessionStatesInterface $sessionStates,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface $passwordForms,
        private \Simtabi\Laranail\AuthKit\Contracts\PasswordHistoryInterface $passwordHistory,
        private \Simtabi\Laranail\AuthKit\Contracts\UsernameHistoryInterface $usernameHistory,
        private \Simtabi\Laranail\AuthKit\Support\CurrentPasswordGuesses $guesses,
    ) {}

    public function execute(Model&Authenticatable $user, string $password): void
    {
        // A locked holder may still delete the account, so wrong guesses have their own budget.
        $this->guesses->assertLeft($user);

        $wrong = false;
        $delete = function () use ($user, $password, &$wrong): void {
            // Re-read and lock the authenticated row: a password changed since authentication
            // must not allow an old proof to authorize this irreversible operation.
            $current = $user->newQuery()->whereKey($user->getKey())->lockForUpdate()->firstOrFail();
            $hash = $current->getAuthPassword();
            if (! is_string($hash) || $hash === '' || $this->passwordForms->matchingForm($password, $hash) === null) {
                $wrong = is_string($hash) && $hash !== '';

                throw ValidationException::withMessages([
                    'password' => $this->translator->get('laranail/authkit::messages.current_password_mismatch'),
                ]);
            }

            // Applications can remove their own dependent records or veto deletion here. These
            // listeners run while the account exists and inside its database transaction.
            $this->events->dispatch(new AccountDeleting($current::class, (string) $current->getAuthIdentifier()));

            // Registered issuers, including Passport, must see the live account to find its tokens.
            $this->issuers->revokeAll($current);
            if ($current instanceof PasskeyUser) {
                $current->passkeys()->delete();
            }
            if ($current instanceof CanResetPassword) {
                $this->deleteResetTokens($current);
            }
            $this->sessions->deleteOthersFor($current);
            $this->emailChanges->cancel($current);

            // Respect application retention policy, but do not leave recoverable credentials on a
            // soft-deleted row that an application might later restore.
            if (in_array(SoftDeletes::class, class_uses_recursive($current), true)) {
                $attributes = [$current->getAuthPasswordName() => $this->hasher->make(bin2hex(random_bytes(32)))];
                foreach (['remember_token', 'two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at'] as $column) {
                    if (array_key_exists($column, $current->getAttributes())) {
                        $attributes[$column] = null;
                    }
                }
                if (array_key_exists('two_factor_method', $current->getAttributes())) {
                    $attributes['two_factor_method'] = 'none';
                }
                if (! $current->forceFill($attributes)->save()) {
                    throw new RuntimeException('Account credentials could not be removed.');
                }
            }
            if (! $current->delete()) {
                throw new RuntimeException('Account deletion was refused.');
            }
            $this->lockout->forget($current, (string) $this->config->get('laranail.authkit.guard', 'web'));
            // Retained sign-in history belongs to the account that is going; drop it in the
            // same transaction, as lockout drops its counter above.
            $this->loginRisk->forget($current, (string) $this->config->get('laranail.authkit.guard', 'web'));
            // And the lock and lifetime state of each of its tokens and browsers.
            $this->sessionStates->forget($current);
            // Its remembered password hashes are credential material: they go with it, on both paths,
            // as the password column itself is replaced on a soft delete.
            $this->passwordHistory->forget($current);

            // Beside the password history, and for the same reason: an account's record goes with
            // the account. Runs whether or not `usernames.history` is on, so turning it off later
            // cannot strand rows it wrote.
            $this->usernameHistory->forget($current);
            // So do any codes outstanding for it, across every purpose and both channels: a live
            // code outlives the row it proves possession of otherwise.
            foreach (OneTimeCodePurpose::cases() as $purpose) {
                foreach ([TwoFactorMethod::EMAIL, TwoFactorMethod::SMS] as $method) {
                    $this->codes->forget($this->identity->for($current, $purpose, $method));
                }
            }
        };

        try {
            $user->getConnection()->transaction($delete);
        } catch (ValidationException $exception) {
            // Counted out here: inside, the count would roll back with the transaction.
            if ($wrong) {
                $this->guesses->failed($user);
            }

            throw $exception;
        }

        $this->events->dispatch(new AccountDeleted($user::class, (string) $user->getAuthIdentifier()));
    }

    private function deleteResetTokens(Model&Authenticatable&CanResetPassword $user): void
    {
        foreach ((array) $this->config->get('auth.passwords', []) as $name => $broker) {
            $provider = $broker['provider'] ?? null;
            $model = is_string($provider) ? $this->config->get('auth.providers.' . $provider . '.model') : null;
            if (! is_string($model) || ! is_subclass_of($model, Model::class)) {
                continue;
            }
            $brokerUser = new $model;
            if ($brokerUser instanceof Authenticatable
                && $brokerUser->getTable() === $user->getTable()
                && $brokerUser->getConnection()->getName() === $user->getConnection()->getName()
                && $brokerUser->getAuthIdentifierName() === $user->getAuthIdentifierName()) {
                $broker = $this->passwords->broker($name);

                // `deleteToken()` is on the concrete `Illuminate\Auth\Passwords\PasswordBroker`,
                // not on the `PasswordBroker` contract this factory is typed to return -- the
                // contract declares only `sendResetLink()` and `reset()`. Laravel's own broker has
                // it, so the unguarded call worked; a custom broker would have been a PHP error in
                // the middle of a deletion, after rows had already gone.
                if ($broker instanceof ConcretePasswordBroker) {
                    $broker->deleteToken($user);
                }
            }
        }
    }
}
