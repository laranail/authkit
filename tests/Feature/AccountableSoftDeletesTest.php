<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\UsernameHistoryInterface;
use Simtabi\Laranail\AuthKit\Contracts\SecurityQuestionsInterface;

beforeEach(function (): void {
    config()->set('laranail.authkit.security_questions.enabled', true);
    config()->set('laranail.authkit.usernames.history', true);
    $this->user = User::query()->create([
        'name'     => 'Ama',
        'email'    => 'ama@example.com',
        'password' => TestCredentials::password(),
    ]);
});

it('adds the columns where they apply', function (): void {
    $morphed = ['authkit_account_lockouts', 'authkit_session_states', 'authkit_login_attempts', 'authkit_username_history', 'authkit_security_answers'];
    $soft = ['authkit_login_attempts', 'authkit_username_history', 'authkit_security_answers', 'passkeys'];

    foreach ($morphed as $table) {
        expect(Schema::hasColumns($table, ['accountable_type', 'accountable_id']))->toBeTrue($table);
    }

    foreach ($soft as $table) {
        expect(Schema::hasColumn($table, 'deleted_at'))->toBeTrue($table);
    }
});

it('soft deletes a replaced security answer, names its account, and brings it back when reused', function (): void {
    $questions = app(SecurityQuestionsInterface::class);
    $answers = ['first_concert' => 'alpha', 'first_vehicle' => 'bravo', 'first_trip' => 'delta'];
    $questions->set($this->user, $answers);
    $questions->set($this->user, ['first_concert' => 'echo', 'first_vehicle' => 'foxtrot', 'first_dish' => 'golf']);

    $row = DB::table('authkit_security_answers')->where('question', 'first_trip')->first();
    expect($row->deleted_at)->not->toBeNull()
        ->and($row->accountable_id)->toBe((string) $this->user->getKey())
        ->and($row->accountable_type)->toBe($this->user->getMorphClass())
        ->and($questions->answered($this->user))->not->toContain('first_trip')
        ->and($questions->verify($this->user, $answers))->toBeFalse();

    $questions->set($this->user, $answers);
    expect($questions->answered($this->user))->toContain('first_trip')
        ->and($questions->verify($this->user, $answers))->toBeTrue();

    $questions->forget($this->user);
    expect(DB::table('authkit_security_answers')->count())->toBe(0);
});

it('ignores a soft-deleted username and removes the history on erasure', function (): void {
    $history = app(UsernameHistoryInterface::class);
    $history->remember($this->user, 'ama');
    DB::table('authkit_username_history')->update(['deleted_at' => now()]);

    expect($history->changedAt($this->user))->toBe([]);

    $history->forget($this->user);
    expect(DB::table('authkit_username_history')->count())->toBe(0);
});

it('keeps spent codes, ended sessions and lockout counters destroyed', function (): void {
    foreach (['authkit_one_time_codes', 'authkit_session_states', 'authkit_account_lockouts'] as $table) {
        expect(Schema::hasColumn($table, 'deleted_at'))->toBeFalse($table);
    }
});
