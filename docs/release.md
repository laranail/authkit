# Release

How a version is cut, and what a release has to carry.

## Versioning

Semantic versioning. While pre-1.0 the minor position carries breaking changes, so consumers pin
with `^0.3`.

`composer.json` declares `branch-alias` `dev-main → 0.3.x-dev`, so a path or dev checkout satisfies
a `^0.3` constraint during development.

## Before tagging

- CI green on `main` — tests and style.
- The naming guard passing. That is what proves no public name regressed to a bare form, which is
  the failure mode that does not announce itself.
- A `CHANGELOG.md` section written for someone deciding whether to upgrade.
- Verified in a real application, not only the package suite — the demo at `laranail/demos/authkit`
  installs this package the way a consumer does.

## Ordering across the family

The siblings depend on this package. When a change here is breaking, tag it first and let the
siblings follow; a sibling tagged against a contract that has not shipped cannot resolve.

## Cutting the release

A `release/vX.Y.Z` branch carries one `Release X.Y.Z` commit, which moves `[Unreleased]` to
`## [X.Y.Z] - <date>` and points `branch-alias` at the new line. Once it merges, a release candidate
is tagged on that merge commit, and the final on the same commit after review:

```bash
git tag vX.Y.Z-rc.1
git push origin vX.Y.Z-rc.1
# after review, on the same commit
git tag vX.Y.Z
git push origin vX.Y.Z
```

A candidate is published as a pre-release and never becomes Latest. A fix found in review lands on
`main` and is tagged `vX.Y.Z-rc.2`; a tag is never moved or reused.

The release body is the CHANGELOG section for that version. A release with auto-generated notes or
a "see CHANGELOG" stub is incomplete — the description is part of the release, not a pointer to it.

## Resolution

`laranail/*` packages resolve through git, not Packagist. Consumers add the repositories block from
[installation](installation.md); nothing is pushed to Packagist as part of a release.

---

[← Docs index](../README.md#documentation)
