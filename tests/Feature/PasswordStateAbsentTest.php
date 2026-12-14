<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Hash;
use Illuminate\Database\Eloquent\Model;
use Simtabi\Laranail\Package\Tools\Testing\TestCredentials;
use Simtabi\Laranail\AuthKit\Contracts\PasswordChangeRequirementsInterface;

// laranail/password-history is suggested, not required. Without its provider nothing stores the
// forced-change flag: no account reads as flagged, and flagging says what to install. This file runs
// without that package's provider; PasswordChangeRequirementTest and PasswordStateTest run with it.

it('treats every account as unflagged, and fails clearly when asked to flag one', function (): void {
    $requirements = app(PasswordChangeRequirementsInterface::class);
    $user = User::factory()->create(['password' => Hash::make(TestCredentials::password())]);

    Model::preventAccessingMissingAttributes();

    try {
        expect($requirements->isRequired($user))->toBeFalse()
            ->and($requirements->isRequired(new GenericUser(['id' => 1])))->toBeFalse();

        $requirements->clear($user);
    } finally {
        Model::preventAccessingMissingAttributes(false);
    }

    expect(fn () => $requirements->flag($user, 'leak'))->toThrow(RuntimeException::class, 'laranail/password-history');
});

it('names the package to install when the command is asked to flag an account', function (): void {
    $user = User::factory()->create();

    $this->artisan('laranail::authkit.require-password-change', ['user' => $user->email, 'reason' => 'leak'])
        ->expectsOutputToContain('laranail/password-history')
        ->assertExitCode(1);
});
