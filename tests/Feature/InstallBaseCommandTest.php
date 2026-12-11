<?php

declare(strict_types=1);

use Illuminate\Console\Command;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Artisan;
use Simtabi\Laranail\AuthKit\Commands\InstallBaseCommand;

/**
 * Stands in for `vendor:publish`, whose destination the provider fixed when it booted. Publishing for
 * real here would write into the test application's own migrations directory.
 */
final class RecordingPublishCommand extends Command
{
    /** @var list<array<string, mixed>> */
    public static array $calls = [];

    protected $signature = 'vendor:publish {--tag=*}';

    public function handle(): int
    {
        self::$calls[] = ['tag' => (array) $this->option('tag')];

        return self::SUCCESS;
    }
}

function skeletonMigration(string $tables): string
{
    $creates = implode("\n", array_map(
        static fn (string $table): string => "        Schema::create('{$table}', function () {});",
        explode(',', $tables),
    ));

    return "<?php\nreturn new class {\n    public function up(): void\n    {\n{$creates}\n    }\n};\n";
}

beforeEach(function (): void {
    $this->databasePath = sys_get_temp_dir() . '/authkit-install-base-' . bin2hex(random_bytes(6));
    $this->migrations = $this->databasePath . '/migrations';
    File::ensureDirectoryExists($this->migrations);
    app()->useDatabasePath($this->databasePath);

    // Replaced: only base tables. Kept: another table beside a base one, an alter, and an unrelated one.
    File::put($this->migrations . '/0001_01_01_000000_create_users_table.php', skeletonMigration('users,password_reset_tokens,sessions'));
    File::put($this->migrations . '/2019_08_19_000000_create_failed_jobs_table.php', skeletonMigration('failed_jobs'));
    File::put($this->migrations . '/2024_01_01_000000_create_users_and_posts_table.php', skeletonMigration('users,posts'));
    File::put($this->migrations . '/2024_02_01_000000_add_phone_to_users_table.php', "<?php\nSchema::table('users', fn () => null);\n");
    File::put($this->migrations . '/2024_03_01_000000_create_posts_table.php', skeletonMigration('posts'));

    RecordingPublishCommand::$calls = [];
    Artisan::registerCommand(new RecordingPublishCommand);

    // Non-vacuity: five files in place, or the assertions below describe an empty directory.
    expect(File::glob($this->migrations . '/*.php'))->toHaveCount(5);
});

afterEach(function (): void {
    File::deleteDirectory($this->databasePath);
});

it('lists what it would replace and changes nothing on a dry run', function (): void {
    $this->artisan('laranail::authkit.install-base', ['--dry-run' => true])
        ->expectsOutputToContain('0001_01_01_000000_create_users_table.php')
        ->expectsOutputToContain('2019_08_19_000000_create_failed_jobs_table.php')
        ->expectsOutputToContain('nothing is deleted')
        ->assertSuccessful();

    expect(File::glob($this->migrations . '/*.php'))->toHaveCount(5)
        ->and(RecordingPublishCommand::$calls)->toBe([]);
});

it('replaces only migrations that create nothing but base tables', function (): void {
    $this->artisan('laranail::authkit.install-base', ['--force' => true])->assertSuccessful();

    expect(File::exists($this->migrations . '/0001_01_01_000000_create_users_table.php'))->toBeFalse()
        ->and(File::exists($this->migrations . '/2019_08_19_000000_create_failed_jobs_table.php'))->toBeFalse()
        ->and(File::exists($this->migrations . '/_replaced-by-authkit/0001_01_01_000000_create_users_table.php'))->toBeTrue()
        ->and(File::exists($this->migrations . '/_replaced-by-authkit/2019_08_19_000000_create_failed_jobs_table.php'))->toBeTrue()
        // Kept: a base table beside another, an alter, and a table that is not a base table.
        ->and(File::exists($this->migrations . '/2024_01_01_000000_create_users_and_posts_table.php'))->toBeTrue()
        ->and(File::exists($this->migrations . '/2024_02_01_000000_add_phone_to_users_table.php'))->toBeTrue()
        ->and(File::exists($this->migrations . '/2024_03_01_000000_create_posts_table.php'))->toBeTrue()
        ->and(RecordingPublishCommand::$calls)->toBe([['tag' => [InstallBaseCommand::PUBLISH_TAG]]]);
});

it('moves nothing when the answer is no', function (): void {
    $this->artisan('laranail::authkit.install-base')
        ->expectsConfirmation('Replace them?', 'no')
        ->assertFailed();

    expect(File::glob($this->migrations . '/*.php'))->toHaveCount(5)
        ->and(File::isDirectory($this->migrations . '/_replaced-by-authkit'))->toBeFalse()
        ->and(RecordingPublishCommand::$calls)->toBe([]);
});

it('changes nothing without a question it can ask', function (): void {
    // Called directly: the test harness's own command wrapper insists on an expected question.
    $exit = Artisan::call('laranail::authkit.install-base', ['--no-interaction' => true]);

    expect($exit)->toBe(1)
        ->and(File::glob($this->migrations . '/*.php'))->toHaveCount(5)
        ->and(RecordingPublishCommand::$calls)->toBe([]);
});

it('refuses to overwrite a file already in the replaced directory', function (): void {
    File::ensureDirectoryExists($this->migrations . '/_replaced-by-authkit');
    File::put($this->migrations . '/_replaced-by-authkit/0001_01_01_000000_create_users_table.php', 'older');

    $this->artisan('laranail::authkit.install-base', ['--force' => true])->assertFailed();

    expect(File::glob($this->migrations . '/*.php'))->toHaveCount(5)
        ->and(File::get($this->migrations . '/_replaced-by-authkit/0001_01_01_000000_create_users_table.php'))->toBe('older');
});

it('names a same-named file it keeps, because publishing would skip authkit\'s copy', function (): void {
    File::put($this->migrations . '/0001_01_01_000001_create_cache_table.php', skeletonMigration('cache,teams'));

    $this->artisan('laranail::authkit.install-base', ['--dry-run' => true])
        ->expectsOutputToContain('0001_01_01_000001_create_cache_table.php exists and also creates tables of its own')
        ->assertSuccessful();
});

it('deletes the files it replaces when told to, and keeps no copy', function (): void {
    $this->artisan('laranail::authkit.install-base', ['--existing' => 'delete', '--force' => true])
        ->expectsOutputToContain('will be DELETED')
        ->assertSuccessful();

    expect(File::exists($this->migrations . '/0001_01_01_000000_create_users_table.php'))->toBeFalse()
        ->and(File::exists($this->migrations . '/2019_08_19_000000_create_failed_jobs_table.php'))->toBeFalse()
        ->and(File::isDirectory($this->migrations . '/_replaced-by-authkit'))->toBeFalse()
        // Still only what creates nothing but base tables.
        ->and(File::glob($this->migrations . '/*.php'))->toHaveCount(3)
        ->and(RecordingPublishCommand::$calls)->toBe([['tag' => [InstallBaseCommand::PUBLISH_TAG]]]);
});

it('asks before deleting', function (): void {
    $this->artisan('laranail::authkit.install-base', ['--existing' => 'delete'])
        ->expectsConfirmation('Delete them?', 'no')
        ->assertFailed();

    expect(File::glob($this->migrations . '/*.php'))->toHaveCount(5);
});

it('leaves every file where it is when told to keep them', function (): void {
    $this->artisan('laranail::authkit.install-base', ['--existing' => 'keep'])->assertSuccessful();

    expect(File::glob($this->migrations . '/*.php'))->toHaveCount(5)
        ->and(File::isDirectory($this->migrations . '/_replaced-by-authkit'))->toBeFalse()
        ->and(RecordingPublishCommand::$calls)->toBe([['tag' => [InstallBaseCommand::PUBLISH_TAG]]]);
});

it('reads the setting from configuration when no option is given', function (): void {
    config()->set('laranail.authkit.base_migrations.existing', 'delete');

    $this->artisan('laranail::authkit.install-base', ['--force' => true])->assertSuccessful();

    expect(File::exists($this->migrations . '/0001_01_01_000000_create_users_table.php'))->toBeFalse()
        ->and(File::isDirectory($this->migrations . '/_replaced-by-authkit'))->toBeFalse();
});

it('lets the option override the configured setting', function (): void {
    config()->set('laranail.authkit.base_migrations.existing', 'delete');

    $this->artisan('laranail::authkit.install-base', ['--existing' => 'move', '--force' => true])->assertSuccessful();

    expect(File::exists($this->migrations . '/_replaced-by-authkit/0001_01_01_000000_create_users_table.php'))->toBeTrue();
});

it('refuses a value it does not know and changes nothing', function (): void {
    $this->artisan('laranail::authkit.install-base', ['--existing' => 'remove', '--force' => true])
        ->expectsOutputToContain('move, delete, keep')
        ->assertFailed();

    expect(File::glob($this->migrations . '/*.php'))->toHaveCount(5);
});

it('names Fortify\'s published two-factor migration, and leaves it in place', function (): void {
    $fortify = $this->migrations . '/2014_10_12_200000_add_two_factor_columns_to_users_table.php';
    File::put($fortify, "<?php\nreturn new class {\n    public function up(): void\n    {\n        Schema::table('users', function () {});\n    }\n};\n");

    $this->artisan('laranail::authkit.install-base', ['--force' => true])
        ->expectsOutputToContain('2014_10_12_200000_add_two_factor_columns_to_users_table.php')
        ->expectsOutputToContain('duplicate column name: two_factor_secret')
        ->assertSuccessful();

    // Removing another package's published file is the application's decision, not this command's.
    expect(File::exists($fortify))->toBeTrue();
});

it('says nothing about Fortify when the application has no such migration', function (): void {
    // The control for the case above: without it, a command that warned unconditionally would pass.
    expect(File::glob($this->migrations . '/*add_two_factor_columns_to_users_table.php'))->toBe([]);

    $this->artisan('laranail::authkit.install-base', ['--force' => true])
        ->doesntExpectOutputToContain('duplicate column name')
        ->assertSuccessful();
});
