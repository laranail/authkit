<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;

trait LoginAliasEnvironment
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('laranail.authkit.lockout.max_attempts', 2);
        $app['config']->set('laranail.authkit.rate_limit.max_attempts', 100);
    }
}

uses(LoginAliasEnvironment::class);

beforeEach(function (): void {
    cache()->flush();
});

/** Lock `$lock`, then answer what `$probe` is told: a lock that follows an alias names an account. */
function probeAfterLocking(string $lock, string $probe): int
{
    $login = fn (string $email) => test()->postJson('api/auth/login', [
        'email'    => $email,
        'password' => TestCredentials::password('wrong'),
    ]);

    $login($lock);
    $login($lock)->assertStatus(429);

    return $login($probe)->getStatusCode();
}

it('locks a differently cased address the same whether or not it is registered', function (): void {
    User::factory()->create(['email' => 'ama@example.com']);

    expect(probeAfterLocking('ama@example.com', 'AMA@example.com'))
        ->toBe(probeAfterLocking('nobody@example.com', 'NOBODY@example.com'));
});

it('does not resolve an account through a spelling only the database collation matches', function (): void {
    if (DB::connection()->getDriverName() !== 'sqlite') {
        $this->markTestSkipped('Stands in for an accent-insensitive collation with a SQLite one.');
    }

    // MySQL's default collations read `áma` and `ama` as one value; this is that, on SQLite.
    $fold = static fn (string $value): string => mb_strtolower(str_replace('á', 'a', $value));
    $pdo = DB::connection()->getPdo();
    method_exists($pdo, 'createCollation')
        ? $pdo->createCollation('ai', static fn (string $a, string $b): int => $fold($a) <=> $fold($b))
        : $pdo->sqliteCreateCollation('ai', static fn (string $a, string $b): int => $fold($a) <=> $fold($b));

    Schema::table('users', function (Blueprint $table): void {
        $table->string('handle')->nullable()->collation('ai');
    });
    config()->set('laranail.authkit.login.identifiers', ['handle']);

    $user = User::factory()->create(['email' => 'ama@example.com']);
    $user->forceFill(['handle' => 'ama'])->save();

    expect(DB::table('users')->where('handle', 'áma')->exists())->toBeTrue()
        ->and(probeAfterLocking('ama', 'áma'))->toBe(probeAfterLocking('nobody', 'nóbody'));
});
