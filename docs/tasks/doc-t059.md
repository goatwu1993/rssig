# DOC-T059 docs: Keep a low-risk pull request's changelog line out of a release that main made since

Task detail for **DOC-T059** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in the review of DOC-T057 (PR #421).

## The gap

A low-risk pull request merges without a rebase when git reports no conflict
(AGENTS.md, "Pre-1.0 flow"). When main has made a release since the branch
started, the release has renamed the "Unreleased" the branch added its line
to, and put a new one above it.

Tried in a scratch repository with `git merge-tree --write-tree`, the release
commit adding its own line under Others:

| the line's group | with the union driver of `.gitattributes` | without it |
|---|---|---|
| Features | clean, under the release | conflict |
| Fixes | clean, under the release | clean, under the release |
| Others | clean, under the release | conflict |

`make pr-check` does not fail: it compares the commit with its merge base,
where the line is still under "Unreleased". Neither does the repository test:
the merged file has the right form. A high-risk pull request is rebased first,
and then `make pr-check` fails it.

## The work

1. Find out whether GitHub's merge uses the union driver, which decides which
   column holds.
2. One way: for a low-risk head that main has moved past, `make pr-check`
   already computes the merge with main; it reads `CHANGELOG.md` from that
   merge, made as GitHub makes it, and fails when the pull request's line is
   not under "Unreleased". It helps only when it runs just before the merge.
