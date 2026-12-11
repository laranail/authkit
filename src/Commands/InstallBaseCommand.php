<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Commands;

use Illuminate\Filesystem\Filesystem;
use Illuminate\Contracts\Config\Repository;
use Simtabi\Laranail\Package\Tools\Commands\Command;

/**
 * Put authkit's base migrations in the application, in place of the skeleton's, after saying which
 * files that replaces.
 *
 * What happens to those files is the application's choice (`laranail.authkit.base_migrations.existing`,
 * or `--existing`): `move` (the default) puts them in `database/migrations/_replaced-by-authkit`,
 * which the migrator does not read because it lists only the top level of a migrations directory;
 * `delete` removes them; `keep` leaves them. No table or row is touched either way, because
 * authkit's copies create a table only when it is missing. A file qualifies only if every table it creates is one of the
 * base tables, so a migration that also creates `posts` stays where it is.
 *
 * It also names Fortify's published two-factor migration where the application has it, because
 * authkit's base `users` table already carries Fortify's three columns and that file adds them with
 * no existence check. On a database where both run, Fortify's fails and takes the whole `migrate`
 * run with it. This command only says so: removing another package's published file is the
 * application's decision, not this command's.
 */
final class InstallBaseCommand extends Command
{
    /** The tables authkit's base migrations create. */
    public const array BASE_TABLES = [
        'users', 'password_reset_tokens', 'sessions',
        'cache', 'cache_locks',
        'jobs', 'job_batches', 'failed_jobs',
    ];

    public const string PUBLISH_TAG = 'laranail::authkit-base-migrations';

    public const string BACKUP_DIRECTORY = '_replaced-by-authkit';

    /**
     * Fortify's published two-factor migration, by the name it keeps once published.
     *
     * Its timestamp prefix travels with the published file, so the suffix is the only stable part.
     */
    public const string FORTIFY_TWO_FACTOR_SUFFIX = 'add_two_factor_columns_to_users_table.php';

    /** What happens to the application's own files: moved aside, removed, or left alone. */
    public const array EXISTING = ['move', 'delete', 'keep'];

    protected $signature = 'laranail::authkit.install-base
        {--existing= : What to do with the application\'s own files: move, delete or keep (default: laranail.authkit.base_migrations.existing)}
        {--dry-run : List what would be replaced and change nothing}
        {--force : Replace without asking}';

    protected $description = 'Publish authkit\'s users, cache and jobs migrations in place of the application\'s own (laranail/authkit).';

    public function handle(Filesystem $files, Repository $config): int
    {
        $existing = $this->option('existing') ?? $config->get('laranail.authkit.base_migrations.existing', 'move');

        if (! is_string($existing) || ! in_array($existing, self::EXISTING, true)) {
            $this->error(sprintf('--existing and laranail.authkit.base_migrations.existing take one of: %s.', implode(', ', self::EXISTING)));

            return self::FAILURE;
        }

        $directory = database_path('migrations');
        $replaceable = $this->replaceable($files, $directory);
        $shipped = array_map('basename', $files->glob(dirname(__DIR__, 2) . '/database/migrations/base/*.php'));

        // Non-vacuity: publishing nothing would report success.
        if ($shipped === []) {
            $this->error('authkit\'s base migrations were not found in the package.');

            return self::FAILURE;
        }

        // A same-named file that is not replaceable (it creates other tables too) would make the
        // publish skip authkit's copy without a word, so it is named here instead.
        $blocked = array_values(array_filter(
            $shipped,
            static fn (string $name): bool => $files->exists($directory . '/' . $name) && ! array_key_exists($name, $replaceable),
        ));

        if ($replaceable !== []) {
            $this->warn(match ($existing) {
                'delete' => 'These migrations create only tables authkit\'s base migrations also create, and will be DELETED:',
                'move'   => 'These migrations create only tables authkit\'s base migrations also create, and will be replaced:',
                'keep'   => 'These migrations create only tables authkit\'s base migrations also create, and will be kept:',
            });

            foreach ($replaceable as $name => $tables) {
                $this->line(sprintf('  %s  (%s)', $name, implode(', ', $tables)));
            }

            $this->newLine();
            $this->line(match ($existing) {
                'delete' => 'Deleted files are not kept anywhere except your version control.',
                'move'   => sprintf('They move to database/migrations/%s; nothing is deleted.', self::BACKUP_DIRECTORY),
                'keep'   => 'They stay, and publishing skips any authkit file of the same name. Both create each table only when it is missing, so running both is harmless.',
            });
            $this->line('No table or row in the database is touched: authkit\'s copies create a table only when it is missing.');

            if ($existing !== 'keep') {
                $this->line('Rolling back a batch that recorded one of these files will report it as missing.');
            }
        } else {
            $this->info('No existing migration is replaced.');
        }

        foreach ($blocked as $name) {
            $this->warn(sprintf('%s exists and also creates tables of its own, so it is kept and authkit\'s copy of that name is not published. Merge them by hand.', $name));
        }

        foreach ($this->fortifyTwoFactorMigrations($files, $directory) as $name) {
            $this->newLine();
            $this->warn(sprintf('%s adds two_factor_secret, two_factor_recovery_codes and two_factor_confirmed_at with no existence check.', $name));
            $this->line('authkit\'s base users table already creates all three, exactly as Fortify declares them, so on a');
            $this->line('database where both run that file fails with "duplicate column name: two_factor_secret" and the');
            $this->line('whole migrate run stops. Delete it, or do not publish it: the columns are identical either way.');
            $this->line('An application whose users table already exists is unaffected -- authkit\'s copy creates nothing there.');
        }

        if ((bool) $this->option('dry-run')) {
            return self::SUCCESS;
        }

        if ($replaceable !== [] && $existing !== 'keep' && ! (bool) $this->option('force') && ! $this->confirm($existing === 'delete' ? 'Delete them?' : 'Replace them?', false)) {
            $this->line('Nothing changed.');

            return self::FAILURE;
        }

        $backup = $directory . '/' . self::BACKUP_DIRECTORY;

        if ($existing === 'move') {
            foreach (array_keys($replaceable) as $name) {
                if ($files->exists($backup . '/' . $name)) {
                    $this->error(sprintf('%s/%s already exists, so nothing was moved. Remove or rename it and run this again.', self::BACKUP_DIRECTORY, $name));

                    return self::FAILURE;
                }
            }

            if ($replaceable !== []) {
                $files->ensureDirectoryExists($backup);
            }
        }

        foreach (array_keys($replaceable) as $name) {
            match ($existing) {
                'move'   => $files->move($directory . '/' . $name, $backup . '/' . $name),
                'delete' => $files->delete($directory . '/' . $name),
                'keep'   => null,
            };
        }

        $this->call('vendor:publish', ['--tag' => self::PUBLISH_TAG]);

        return self::SUCCESS;
    }

    /**
     * Fortify's published two-factor migration in the application's own directory, by file name.
     *
     * Matched on the file name, because that file adds columns with `Schema::table` and so is
     * invisible to {@see replaceable()}, which reads `Schema::create` calls. There is normally one;
     * a list is returned because an application that published it twice under two prefixes has two,
     * and naming only the first would leave the second to fail.
     *
     * @return list<string>
     */
    private function fortifyTwoFactorMigrations(Filesystem $files, string $directory): array
    {
        return array_values(array_map(
            'basename',
            array_filter(
                $files->glob($directory . '/*.php'),
                static fn (string $path): bool => str_ends_with(basename($path), self::FORTIFY_TWO_FACTOR_SUFFIX),
            ),
        ));
    }

    /**
     * The migrations in the application's own directory that create only base tables, by file name.
     *
     * Read from the file's `Schema::create` calls and not from its name, since an older application
     * names these differently. A file with no recognisable create call, or with one for any other
     * table, is not listed: leaving a file is the safe error, moving one is not.
     *
     * @return array<string, list<string>>
     */
    private function replaceable(Filesystem $files, string $directory): array
    {
        $found = [];

        foreach ($files->glob($directory . '/*.php') as $path) {
            preg_match_all('/Schema::(?:connection\([^)]*\)->)?create\(\s*[\'"]([^\'"]+)[\'"]/', $files->get($path), $matches);
            $tables = array_values(array_unique($matches[1]));

            if ($tables !== [] && array_diff($tables, self::BASE_TABLES) === []) {
                $found[basename($path)] = $tables;
            }
        }

        ksort($found);

        return $found;
    }
}
