<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Support;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\CanResetPassword;
use Illuminate\Contracts\Auth\PasswordBrokerFactory;
use Illuminate\Auth\Passwords\PasswordBroker as ConcretePasswordBroker;

/** Ends the reset links outstanding for an account, on every broker over its table. */
final readonly class ResetTokens
{
    public function __construct(
        private Repository $config,
        private PasswordBrokerFactory $passwords,
    ) {}

    public function forget(Model&Authenticatable&CanResetPassword $user): void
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
