<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Simtabi\Laranail\AuthKit\Actions\SanctumTokenIssuer;

/*
 * `two-factor:verified` is what RequireTwoFactorAuthentication trusts when a token answers the
 * challenge. It is reserved for issuance that has actually completed two-factor verification, so
 * neither a caller nor a misconfigured default scope may mint it.
 */

/** @return array<int, string> */
function sanctumTokenAbilities(User $user): array
{
    return $user->tokens()->firstOrFail()->abilities;
}

it('strips the reserved ability from explicit abilities when unverified', function (array $abilities, array $expected): void {
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user, abilities: $abilities);

    expect(sanctumTokenAbilities($user))->toBe($expected);
})->with([
    'marker mixed with other abilities' => [['user:read', 'two-factor:verified'], ['user:read']],
    'marker only'                       => [['two-factor:verified'], []],
    'duplicate markers and mixed order' => [['two-factor:verified', 'user:read', 'two-factor:verified', 'user:update-profile'], ['user:read', 'user:update-profile']],
    'marker alongside wildcard'         => [['*', 'two-factor:verified'], ['*']],
]);

it('strips the reserved ability from configured default abilities when unverified', function (array $defaults, array $expected): void {
    config()->set('laranail.authkit.tokens.abilities', $defaults);
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user);

    expect(sanctumTokenAbilities($user))->toBe($expected);
})->with([
    'mixed default abilities'   => [['user:read', 'two-factor:verified', 'user:update-profile'], ['user:read', 'user:update-profile']],
    'duplicate default markers' => [['user:read', 'two-factor:verified', 'two-factor:verified'], ['user:read']],
    'marker only default'       => [['two-factor:verified'], []],
]);

it('keeps the reserved ability once when two-factor is verified', function (?array $abilities, array $defaults, array $expected): void {
    config()->set('laranail.authkit.tokens.abilities', $defaults);
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user, abilities: $abilities, twoFactorVerified: true);

    expect(sanctumTokenAbilities($user))->toBe($expected);
})->with([
    'verified explicit abilities'         => [['user:read'], ['user:read'], ['user:read', 'two-factor:verified']],
    'verified explicit existing marker'   => [['user:read', 'two-factor:verified'], ['user:read'], ['user:read', 'two-factor:verified']],
    'verified explicit duplicate markers' => [['user:read', 'two-factor:verified', 'two-factor:verified'], ['user:read'], ['user:read', 'two-factor:verified']],
    'verified defaults with marker'       => [null, ['user:read', 'two-factor:verified'], ['user:read', 'two-factor:verified']],
    'verified defaults without marker'    => [null, ['user:read'], ['user:read', 'two-factor:verified']],
]);

it('keeps the wildcard fallback when configured default abilities are empty', function (): void {
    config()->set('laranail.authkit.tokens.abilities', []);
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user);

    expect(sanctumTokenAbilities($user))->toBe(['*']);
});
