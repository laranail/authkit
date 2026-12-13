<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Illuminate\Support\Facades\Schema;
use Simtabi\Laranail\AuthKit\Contracts\ChosenPasswordsInterface;

// Without laranail/password-history nothing stores whether the holder chose the password, so the
// answer is unknown rather than a guess. With it, PasswordStateTest covers the recorded cases. This
// file runs without that package's provider.

it('answers unknown, and changes nothing, while no package stores the fact', function (): void {
    $user = User::factory()->create();
    $chosen = app(ChosenPasswordsInterface::class);

    expect($chosen->chosen($user))->toBeNull();

    $chosen->record($user);
    $chosen->forget($user);

    expect($chosen->chosen($user->fresh()))->toBeNull()
        ->and(Schema::hasColumn('users', 'password_set_at'))->toBeFalse()
        ->and(Schema::hasColumn('users', 'password_change_required_at'))->toBeFalse();
});
