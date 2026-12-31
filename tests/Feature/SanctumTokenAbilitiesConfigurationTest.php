<?php

declare(strict_types=1);

use Workbench\App\Models\User;
use Simtabi\Laranail\AuthKit\Actions\SanctumTokenIssuer;

/*
 * Default token abilities must fail closed. Only an explicit wildcard configuration may mint a
 * wildcard token; missing, empty or malformed configuration must never widen a token's scope.
 */

/** @return array<int, string> */
function configuredTokenAbilities(User $user): array
{
    return $user->tokens()->firstOrFail()->abilities;
}

it('issues a token with no abilities when the abilities key is missing', function (): void {
    $tokens = config()->get('laranail.authkit.tokens');
    unset($tokens['abilities']);
    config()->set('laranail.authkit.tokens', $tokens);

    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user);

    expect(configuredTokenAbilities($user))->toBe([]);
});

it('issues a token with no abilities when the configured abilities array is empty', function (): void {
    config()->set('laranail.authkit.tokens.abilities', []);
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user);

    expect(configuredTokenAbilities($user))->toBe([]);
});

it('issues a token with no abilities when configured abilities are not an array', function (mixed $abilities): void {
    config()->set('laranail.authkit.tokens.abilities', $abilities);
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user);

    expect(configuredTokenAbilities($user))->toBe([]);
})->with([
    'null'    => [null],
    'string'  => ['user:read'],
    'integer' => [123],
    'boolean' => [true],
]);

it('keeps the wildcard when it is explicitly configured', function (): void {
    config()->set('laranail.authkit.tokens.abilities', ['*']);
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user);

    expect(configuredTokenAbilities($user))->toBe(['*']);
});

it('filters configured abilities down to strings', function (array $abilities, array $expected): void {
    config()->set('laranail.authkit.tokens.abilities', $abilities);
    $user = User::factory()->create();

    app(SanctumTokenIssuer::class)->issue($user);

    expect(configuredTokenAbilities($user))->toBe($expected);
})->with([
    'normal abilities' => [['user:read', 'user:update-profile'], ['user:read', 'user:update-profile']],
    'mixed values'     => [['user:read', 42, null, ['nested'], 'user:update-profile'], ['user:read', 'user:update-profile']],
]);
