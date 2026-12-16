<?php

declare(strict_types=1);

/**
 * The documentation standard, enforced.
 *
 * Every rule here was broken at least once in this repository while every test passed, which is
 * the whole argument for the file: a convention nobody enforces is a preference. The publish-tag
 * rule is the sharpest of them — `installation.md` listed two of four migration tags, so a reader
 * following it could not enable account lockout or suspicious login at all.
 */
function docPages(): array
{
    $pages = glob(dirname(__DIR__, 2) . '/docs/*.md');

    // A floor, not merely "not empty": a glob that stops matching would let every assertion
    // below pass having inspected nothing.
    expect($pages)->toHaveCount(42);

    return $pages;
}

it('ends every documentation page at the index', function (): void {
    $footer = '[← Docs index](../README.md#documentation)';

    // `toContain` was what this asserted, while the name promised the page *ends* there -- so a
    // page carrying the footer in the middle, with prose after it, passed. Found by making exactly
    // that mistake: a section appended below the footer, guard green. Assert the position the name
    // claims, and that the footer appears once, so a page holding it twice fails too.
    foreach (docPages() as $page) {
        $contents = rtrim((string) file_get_contents($page));

        expect($contents)->toEndWith($footer)
            ->and(substr_count($contents, $footer))->toBe(1);
    }
});

it('links every documentation page from the README index', function (): void {
    $readme = file_get_contents(dirname(__DIR__, 2) . '/README.md');

    foreach (docPages() as $page) {
        expect($readme)->toContain('](docs/' . basename($page) . ')');
    }
});

/** Top-level headings in a page. A `# ` line inside a fenced block is a shell or env comment. */
function docTopLevelHeadingCount(string $markdown): int
{
    $fenced = false;
    $headings = 0;
    foreach (explode("\n", $markdown) as $line) {
        if (str_starts_with($line, '```')) {
            $fenced = ! $fenced;
        } elseif (! $fenced && str_starts_with($line, '# ')) {
            $headings++;
        }
    }

    return $headings;
}

it('gives every documentation page exactly one top-level heading', function (): void {
    foreach (docPages() as $page) {
        expect(docTopLevelHeadingCount(file_get_contents($page)))->toBe(1, basename($page) . ' must have exactly one H1');
    }
});

it('reads a comment in a fenced block as code, and a second heading outside one as a heading', function (): void {
    expect(docTopLevelHeadingCount("# Title\n\n```env\n# a comment\nKEY=value\n```\n"))->toBe(1)
        ->and(docTopLevelHeadingCount("# Title\n\n# Second\n"))->toBe(2);
});

/**
 * The `AUTHKIT_*` names a page mentions. A name ending in `_`, as in `AUTHKIT_PASSWORD_*`, is a family
 * of names written as a prefix, not a variable, and is not one the config could read.
 *
 * @return list<string>
 */
function docEnvironmentNames(string $markdown): array
{
    preg_match_all('/\b(AUTHKIT_[A-Z0-9_]*[A-Z0-9])(?![A-Z0-9_])/', $markdown, $found);

    return $found[1];
}

it('reads a written prefix as a family of names, and a full name as a variable', function (): void {
    expect(docEnvironmentNames('Set `AUTHKIT_PASSWORD_*`, or `AUTHKIT_LOCKOUT_ENABLED=true`.'))
        ->toBe(['AUTHKIT_LOCKOUT_ENABLED']);
});

it('documents every environment variable the config reads, and reads every one it documents', function (): void {
    $root = dirname(__DIR__, 2);

    preg_match_all(
        "/env\(\s*(?:key:\s*)?'(AUTHKIT_[A-Z0-9_]+)'/",
        file_get_contents($root . '/config/laranail/authkit.php'),
        $inConfig,
    );

    $documented = [];
    foreach ([...docPages(), $root . '/README.md'] as $page) {
        $documented = [...$documented, ...docEnvironmentNames(file_get_contents($page))];
    }

    $inConfig = array_unique($inConfig[1]);
    $documented = array_unique($documented);

    // Named in docs/upgrading.md, where social login moved out of this package; read by
    // laranail/authkit-social-login's config, not this one. Measured 2026-12-10: two names. Each
    // entry must still be documented and must not be read here, so the list cannot go stale.
    $readBySocialLogin = ['AUTHKIT_GOOGLE_CLIENT_ID', 'AUTHKIT_SOCIAL_ENABLED'];
    expect(array_values(array_diff($readBySocialLogin, $documented)))->toBe([], 'exempt but no longer documented')
        ->and(array_values(array_intersect($readBySocialLogin, $inConfig)))->toBe([], 'exempt but read by this config');
    $documented = array_diff($documented, $readBySocialLogin);

    // Non-vacuity: a regex that stopped matching would make both differences empty and pass.
    expect($inConfig)->not->toBeEmpty()->and($documented)->not->toBeEmpty();

    expect(array_values(array_diff($inConfig, $documented)))->toBe([], 'read by config, undocumented');
    expect(array_values(array_diff($documented, $inConfig)))->toBe([], 'documented, not read by config');
});

it('tells the reader about every migration the provider publishes', function (): void {
    $root = dirname(__DIR__, 2);

    // Derived from the provider itself, never a hand-written list: a tag added there without a
    // line in installation.md is a feature the reader cannot install.
    preg_match_all(
        "/'(laranail::authkit-[a-z-]+-migrations)'/",
        file_get_contents($root . '/src/Providers/AuthKitServiceProvider.php'),
        $tags,
    );

    $tags = array_unique($tags[1]);
    expect($tags)->toHaveCount(10);

    $installation = file_get_contents($root . '/docs/installation.md');
    foreach ($tags as $tag) {
        expect($installation)->toContain($tag);
    }
});

it('lists every laranail package it requires as a repository in the install blocks', function (): void {
    $root = dirname(__DIR__, 2);
    $required = array_values(array_filter(
        array_keys(json_decode((string) file_get_contents($root . '/composer.json'), true)['require']),
        static fn (string $name): bool => str_starts_with($name, 'laranail/'),
    ));

    // Non-vacuity: the manifest must name at least package-tools and otp.
    expect(count($required))->toBeGreaterThanOrEqual(2);

    foreach (['README.md', 'docs/installation.md'] as $file) {
        $text = (string) file_get_contents($root . '/' . $file);

        foreach ($required as $name) {
            expect($text)->toContain('https://github.com/' . $name . '.git');
        }
    }
});
