<?php

declare(strict_types=1);

namespace Tests\Feature;

use LogicException;
use Illuminate\Http\Request;
use Workbench\App\Models\User;
use Illuminate\Contracts\Auth\Authenticatable;
use Simtabi\Laranail\AuthKit\Enums\AuthStatus;
use Simtabi\Laranail\AuthKit\Support\AuthResult;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/**
 * Both invariants below were previously unexpressed, and each stood behind a cluster of
 * static-analysis findings: 25 reading "Authenticatable|null given" from `$request->user()`, and 6
 * from `AuthResult::$user`. Nothing enforced them, so a route registered without authentication
 * middleware, or a refused result reaching the passed branch, was a TypeError inside a service.
 */
it('refuses to resolve a user the request does not carry', function (): void {
    $controller = new class
    {
        use ResolvesAuthenticatedUser;

        public function call(Request $request): Authenticatable
        {
            return $this->authenticatedUser($request);
        }
    };

    $request = Request::create('/user/two-factor');

    // Non-vacuity: the request really has no user, so the throw below is the code under test and
    // not an unrelated failure.
    expect($request->user())->toBeNull();

    expect(fn (): Authenticatable => $controller->call($request))
        ->toThrow(LogicException::class);
});

it('names the route when the user is missing, because only a misconfigured route causes it', function (): void {
    $controller = new class
    {
        use ResolvesAuthenticatedUser;

        public function call(Request $request): Authenticatable
        {
            return $this->authenticatedUser($request);
        }
    };

    try {
        $controller->call(Request::create('/user/two-factor'));
        $this->fail('expected a LogicException');
    } catch (LogicException $e) {
        expect($e->getMessage())
            ->toContain('user/two-factor')
            ->and($e->getMessage())->toContain('authentication middleware');
    }
});

it('refuses to read the user of a result that did not pass', function (): void {
    foreach ([AuthResult::failed(), AuthResult::throttled(60), AuthResult::locked(60)] as $result) {
        expect($result->status)->not->toBe(AuthStatus::Passed)
            ->and(fn (): Authenticatable => $result->authenticated())->toThrow(LogicException::class);
    }
});

it('returns the user of a result that did pass', function (): void {
    $user = new User(['email' => 'ama@example.com']);
    $result = AuthResult::passed($user);

    // The positive half: an accessor that only ever threw would satisfy the test above while
    // breaking every login.
    expect($result->authenticated())->toBe($user)
        ->and($result->status)->toBe(AuthStatus::Passed);
});
