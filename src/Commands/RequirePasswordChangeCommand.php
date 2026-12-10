<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Commands;

use RuntimeException;
use Illuminate\Contracts\Config\Repository;
use Simtabi\Laranail\AuthKit\Support\AuthKit;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\Package\Tools\Commands\Command;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

/**
 * Flags an account to change its password before it does anything else, on evidence that the
 * password is compromised (NIST SP 800-63B-4 3.1.1.2).
 *
 * The account is looked up through the configured guard's provider: by its key when the argument is
 * a number, then by each login column (`email`, `username`, ...) in order. The flag lifts when the password is
 * updated or reset. Routes behind `laranail-authkit-password-change` refuse a flagged account.
 */
final class RequirePasswordChangeCommand extends Command
{
    protected $signature = 'laranail::authkit.require-password-change
        {user : The account\'s numeric id, or a value of one of its login columns such as its email address}
        {reason : Why, as the PasswordChangeRequired event will carry it (for example: "found in a paste")}';

    protected $description = 'Require an account to change its password before it does anything else (laranail/authkit).';

    public function handle(Repository $config, AuthFactory $auth, PasswordChangeRequirementsInterface $requirements): int
    {
        $identifier = $this->argument('user');
        $reason = $this->argument('reason');
        $identifier = is_string($identifier) ? $identifier : '';
        $reason = is_string($reason) ? trim($reason) : '';

        if ($reason === '') {
            $this->error('Give a reason: it is what the PasswordChangeRequired event carries to an audit log.');

            return self::FAILURE;
        }

        $user = $this->find($auth, (string) $config->get('laranail.authkit.guard', 'web'), $identifier);

        if ($user === null) {
            $this->error(sprintf('No account matches [%s].', $identifier));

            return self::FAILURE;
        }

        try {
            $flagged = $requirements->flag($user, $reason);
        } catch (RuntimeException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->info($flagged
            ? sprintf('Account [%s] must change its password before it does anything else.', $user->getAuthIdentifier())
            : sprintf('Account [%s] was already required to change its password; nothing changed.', $user->getAuthIdentifier()));

        return self::SUCCESS;
    }

    private function find(AuthFactory $auth, string $guard, string $identifier): ?Authenticatable
    {
        $provider = $auth->guard($guard)->getProvider();

        // Only a number is tried as a key: PostgreSQL refuses to compare an integer key with text,
        // so an address passed as an id would be an error, not a miss.
        if (ctype_digit($identifier)) {
            $user = $provider->retrieveById($identifier);

            if ($user !== null) {
                return $user;
            }
        }

        foreach (AuthKit::loginIdentifiers() as $column) {
            $user = $provider->retrieveByCredentials([$column => $identifier]);

            if ($user !== null) {
                return $user;
            }
        }

        return null;
    }
}
