<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Event;
use Illuminate\Validation\ValidationException;
use Illuminate\Http\Exceptions\ThrottleRequestsException;
use Simtabi\Laranail\AuthKit\Events\SecurityAnswersUpdated;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\SecurityQuestionsInterface;

function securityQuestions(): SecurityQuestionsInterface
{
    return app(SecurityQuestionsInterface::class);
}

beforeEach(function (): void {
    config()->set('laranail.authkit.security_questions.enabled', true);
    $this->user = User::create(['name' => 'Ama', 'email' => 'ama@example.com', 'password' => Hash::make(TestCredentials::password())]);
    $this->answers = ['first_concert' => 'Blue  Notes', 'first_dish' => 'Pilau', 'first_trip' => 'Lamu'];
});

it('offers the preset questions and an application\'s own', function (): void {
    expect(securityQuestions()->questions())->toHaveCount(8);

    config()->set('laranail.authkit.security_questions.questions', ['first_dish', 'pet' => 'Which pet?']);

    expect(securityQuestions()->questions())->toBe([
        'first_dish' => 'What was the first dish you learned to cook well?',
        'pet'        => 'Which pet?',
    ]);
});

it('keeps only hashes, and accepts the same answers however they are spaced or cased', function (): void {
    Event::fake([SecurityAnswersUpdated::class]);
    securityQuestions()->set($this->user, $this->answers);

    expect(DB::table('authkit_security_answers')->pluck('answer')->implode(' '))->not->toContain('pilau')
        ->and(securityQuestions()->answered($this->user))->toBe(array_keys($this->answers))
        ->and(securityQuestions()->verify($this->user, ['first_concert' => ' blue notes ', 'first_dish' => 'PILAU', 'first_trip' => 'lamu']))->toBeTrue()
        ->and(securityQuestions()->verify($this->user, ['first_dish' => 'pilau', 'first_trip' => 'lamu']))->toBeFalse();

    Event::assertDispatched(SecurityAnswersUpdated::class);
});

it('refuses too few, unknown, short and repeated answers', function (array $answers): void {
    expect(fn () => securityQuestions()->set($this->user, $answers))->toThrow(ValidationException::class)
        ->and(securityQuestions()->answered($this->user))->toBe([]);
})->with([
    'too few'  => [['first_dish' => 'pilau']],
    'unknown'  => [['first_dish' => 'pilau', 'first_trip' => 'lamu', 'nope' => 'other']],
    'short'    => [['first_dish' => 'pilau', 'first_trip' => 'lamu', 'first_concert' => 'a']],
    'repeated' => [['first_dish' => 'pilau', 'first_trip' => 'Pilau', 'first_concert' => 'taarab']],
]);

it('stops guessing after the budget is spent', function (): void {
    securityQuestions()->set($this->user, $this->answers);

    foreach (range(1, 5) as $try) {
        expect(securityQuestions()->verify($this->user, ['first_dish' => 'wrong']))->toBeFalse();
    }

    expect(fn () => securityQuestions()->verify($this->user, $this->answers))->toThrow(ThrottleRequestsException::class);
});

it('is off by default and forgets an account\'s answers', function (): void {
    securityQuestions()->set($this->user, $this->answers);
    config()->set('laranail.authkit.security_questions.enabled', false);

    expect(securityQuestions()->verify($this->user, $this->answers))->toBeFalse();

    securityQuestions()->forget($this->user);

    expect(DB::table('authkit_security_answers')->count())->toBe(0);
});
