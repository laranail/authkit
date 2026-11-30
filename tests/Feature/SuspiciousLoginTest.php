<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Auth\Events\Login as FrameworkLogin;
use Simtabi\Laranail\AuthKit\Services\LoginRiskAssessor;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Events\SuspiciousLoginDetected;
use Simtabi\Laranail\AuthKit\Contracts\LoginRiskCheckInterface;
use Simtabi\Laranail\AuthKit\Notifications\SuspiciousLoginAlert;

trait SuspiciousLoginEnvironment
{
    protected function defineEnvironment($app): void
    {
        // Without this the base TestCase's own environment never runs, and app.key in
        // particular is left empty — which would make the keyed digests unkeyed.
        parent::defineEnvironment($app);
        $app['config']->set('laranail.authkit.suspicious_login.enabled', true);
    }
}

uses(SuspiciousLoginEnvironment::class);

const KNOWN_IP = '203.0.113.7';
const KNOWN_AGENT = 'KnownAgent/1.0';

beforeEach(function (): void {
    $this->user = User::factory()->create(['password' => TestCredentials::password()]);
});

/**
 * Resolved on use, never in beforeEach. The binding is scoped, so resolving it earlier would
 * capture the real event and notification dispatchers and a later Event::fake()/Notification::fake()
 * would assert against a service that never saw them.
 */
function assessor(): LoginRiskAssessor
{
    return app(LoginRiskAssessor::class);
}

function attempts(): array
{
    return DB::table('authkit_login_attempts')->get()->map(fn ($r) => (array) $r)->all();
}

function signIn(string $ip = KNOWN_IP, string $agent = KNOWN_AGENT, bool $ok = true)
{
    return assessor()->record(test()->user, 'web', $ip, $agent, $ok);
}

it('records nothing at all while the feature is off', function (): void {
    config()->set('laranail.authkit.suspicious_login.enabled', false);
    Notification::fake();

    expect(app(LoginRiskAssessor::class)->record($this->user, 'web', KNOWN_IP, KNOWN_AGENT, true))->toBeNull()
        ->and(attempts())->toHaveCount(0);

    Notification::assertNothingSent();
});

it('does not treat the first sign-in an account ever makes as suspicious', function (): void {
    Notification::fake();

    $assessment = signIn();

    expect($assessment->score)->toBe(0)
        ->and($assessment->reasons)->toBe([])
        ->and($assessment->suspicious)->toBeFalse()
        ->and(attempts())->toHaveCount(1);

    Notification::assertNothingSent();
});

it('scores nothing when the same account returns from the same address and client', function (): void {
    signIn();

    expect(signIn()->score)->toBe(0)
        ->and(attempts())->toHaveCount(2);
});

it('reports a sign-in from a client the account has never used', function (): void {
    Notification::fake();
    Event::fake([SuspiciousLoginDetected::class]);
    signIn();

    $assessment = signIn(agent: 'StrangeAgent/9.9');

    expect($assessment->score)->toBe(25)
        ->and($assessment->reasons)->toBe(['new_device'])
        ->and($assessment->suspicious)->toBeTrue();

    Event::assertDispatched(SuspiciousLoginDetected::class, fn (SuspiciousLoginDetected $e): bool => $e->guard === 'web'
        && $e->userId === (string) $this->user->getAuthIdentifier()
        && $e->reasons === ['new_device']);
    Notification::assertSentTo($this->user, SuspiciousLoginAlert::class);
});

it('keeps a bare change of address below the reporting threshold', function (): void {
    Notification::fake();
    signIn();

    $assessment = signIn(ip: '198.51.100.4');

    expect($assessment->score)->toBe(10)
        ->and($assessment->reasons)->toBe(['new_ip'])
        ->and($assessment->suspicious)->toBeFalse();

    Notification::assertNothingSent();
});

it('reports a success that follows a run of failures', function (): void {
    Notification::fake();
    signIn();
    foreach (range(1, 3) as $ignored) {
        signIn(ok: false);
    }

    $assessment = signIn();

    expect($assessment->reasons)->toContain('recent_failures')
        ->and($assessment->suspicious)->toBeTrue();

    Notification::assertSentTo($this->user, SuspiciousLoginAlert::class);
});

it('ignores failures that fall outside the burst window', function (): void {
    signIn();
    foreach (range(1, 3) as $ignored) {
        signIn(ok: false);
    }
    // Age the failures past the window rather than shortening the window, so the query's own
    // time comparison is what is under test.
    DB::table('authkit_login_attempts')->where('successful', false)
        ->update(['occurred_at' => now()->getTimestamp() - 7200]);

    expect(signIn()->reasons)->not->toContain('recent_failures');
});

it('retains no plaintext address or client string', function (): void {
    signIn();

    $dump = json_encode(attempts(), JSON_THROW_ON_ERROR);

    expect($dump)->not->toContain(KNOWN_IP)
        ->and($dump)->not->toContain(KNOWN_AGENT);

    // Positive control: the digests are present and are exactly the keyed hash, so the absence
    // above is the values being hashed and not the columns being empty.
    $row = attempts()[0];
    // The key must be real, or hash_hmac would be keyed on '' and this test would pass
    // while proving nothing about the keying.
    expect((string) config('app.key'))->not->toBe('');
    expect($row['ip_hash'])->toBe(hash_hmac('sha256', KNOWN_IP, (string) config('app.key')))
        ->and($row['device_hash'])->toBe(hash_hmac('sha256', KNOWN_AGENT, (string) config('app.key')))
        ->and($row['ip_hash'])->not->toBe($row['device_hash']);
});

it('records a failed attempt without storing any credential material', function (): void {
    $password = TestCredentials::password();
    signIn(ok: false);

    $row = attempts()[0];

    expect((bool) $row['successful'])->toBeFalse()
        ->and((int) $row['risk_score'])->toBe(0)
        ->and(json_encode($row, JSON_THROW_ON_ERROR))->not->toContain($password);
});

it('drops the retained attempts belonging to an account that is forgotten', function (): void {
    $other = User::factory()->create(['password' => TestCredentials::password()]);
    signIn();
    assessor()->record($other, 'web', KNOWN_IP, KNOWN_AGENT, true);
    expect(attempts())->toHaveCount(2);

    assessor()->forget($this->user, 'web');

    // The other account's history survives: forgetting is scoped to one account key.
    expect(attempts())->toHaveCount(1);
});

it('prunes attempts past the retention window and keeps the rest', function (): void {
    signIn();
    DB::table('authkit_login_attempts')->update(['occurred_at' => now()->getTimestamp() - 100 * 86400]);
    signIn();

    expect(assessor()->prune(90))->toBe(1)
        ->and(attempts())->toHaveCount(1);
});

it('builds every check named in the configuration', function (): void {
    $configured = (array) config('laranail.authkit.suspicious_login.checks');

    // Non-vacuity first: a discovery-driven assertion that discovers nothing passes trivially.
    expect($configured)->toHaveCount(3);

    foreach ($configured as $class) {
        $check = app($class);
        expect($check)->toBeInstanceOf(LoginRiskCheckInterface::class)
            ->and($check->score())->toBeGreaterThan(0);
    }
});

it('records a sign-in dispatched through the framework login event', function (): void {
    $this->app->instance('request', Request::create('/login', 'POST', server: [
        'REMOTE_ADDR'     => '198.51.100.9',
        'HTTP_USER_AGENT' => 'WiringAgent/2.0',
    ]));

    event(new FrameworkLogin('web', $this->user, false));

    expect(attempts())->toHaveCount(1)
        ->and(attempts()[0]['ip_hash'])->toBe(hash_hmac('sha256', '198.51.100.9', (string) config('app.key')));
});
