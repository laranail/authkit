<?php

declare(strict_types=1);

namespace Tests\Architecture;

/**
 * A regenerated baseline absorbs whatever is true at the moment it runs, defects included.
 *
 * That is not hypothetical. While the Authenticatable work was in progress, a file-wide rewrite left
 * `$user` undefined inside `LoginController::passed()`. PHP 8 treats that as a warning evaluating to
 * null, so the code silently passed null -- the exact defect the change existed to remove -- and the
 * whole suite stayed green. `--generate-baseline` then wrote the finding into the baseline, where it
 * would have been indistinguishable from the 56 legitimate entries and carried into every later run.
 *
 * So the baseline is not a free-form exemption list. Some findings mean "this type is imprecise",
 * which is what a baseline is for; others mean "this code cannot work as written", which a baseline
 * must never be allowed to hold. This pins the second set.
 *
 * `property.notFound` is deliberately NOT denied: the one entry carrying it is
 * `OneTimeCode::$token`, an Eloquent attribute Larastan cannot see on the model, which is the
 * imprecise-type case rather than a defect.
 */
it('admits no finding that means the code cannot work as written', function (): void {
    $path = dirname(__DIR__, 2) . '/phpstan-baseline.neon';

    expect($path)->toBeFile();

    $baseline = file_get_contents($path);
    expect($baseline)->toBeString()->not->toBeEmpty();

    // Non-vacuity. What this guards against is the parser silently matching nothing -- a moved or
    // emptied file, or a baseline format change -- which would satisfy every assertion below by
    // holding nothing. It is deliberately NOT a record of how large the baseline is: the baseline
    // is meant to shrink, and a floor tracking its size would have to be lowered on every
    // improvement, which trains the next reader to lower it rather than to ask why it moved. So the
    // floor sits well under the real count and stays put. Re-derived 2026-12-09: 14 entries, down
    // from 56, after the shape and nullability groups were closed.
    $entries = preg_match_all('/^\h+identifier: /m', $baseline);
    expect($entries)->toBeGreaterThan(5);

    // Stronger than the floor, and self-calibrating: every entry carries both an identifier and a
    // count, so the two tallies must agree. They diverge if the format changes under either regex.
    expect($entries)->toBe(preg_match_all('/^\h+count: /m', $baseline));

    // Each of these means the code is wrong, not merely under-described.
    $inadmissible = [
        'variable.undefined',
        'variable.uninitialized',
        'class.notFound',
        'function.notFound',
        'method.notFound',
        'staticMethod.notFound',
        'constant.notFound',
        'classConstant.notFound',
        'deadCode.unreachable',
        'instanceof.alwaysFalse',
        'booleanNot.alwaysTrue',
        'booleanNot.alwaysFalse',
    ];

    // The list itself must not silently empty out.
    expect($inadmissible)->toHaveCount(12);

    $found = [];
    foreach ($inadmissible as $identifier) {
        if (preg_match('/^\h+identifier: ' . preg_quote($identifier, '/') . '\h*$/m', $baseline) === 1) {
            $found[] = $identifier;
        }
    }

    expect($found)->toBe(
        [],
        'phpstan-baseline.neon holds a finding that means the code cannot work as written: '
        . implode(', ', $found)
        . '. Fix the code; regenerating the baseline over it is how a real defect becomes permanent.',
    );
});
