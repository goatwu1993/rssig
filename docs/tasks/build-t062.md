# BUILD-T062 build: Take the changelog line out of each pull request, and have the release write its section

Task detail for **BUILD-T062** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Source

The owner, 2026-12-24, in order:

1. typed "make the changelog deterministic as release please does. ( or just
   use release please";
2. to "How shall the changelog be built from the commit titles?", chose "Own
   script, at release (Recommended)";
3. typed "i change my mind. maybe just release please i dont think it needs a
   bot";
4. to "How shall release-please run?", typed "is it already deterministic
   now?";
5. to "The lines are already the titles, only typed by hand. Who shall write
   them from now on?", typed "lets hand written when release". Not picked:
   "Own script, at release (Recommended)", "release-please as an Action",
   "release-please by hand" and "Keep typing the line".

The coordinating session's reading, not the owner's words: no pull request
writes a changelog line; the release writes its section by hand, at release
time, from the commit titles; there is no script of ours and no release-please;
the form of a line that PR #421 set stays.

This replaces the owner's answer "Each pull request writes a line" (DOC-T057,
PR #421;
[harness version 15](../harness-history.md#15-one-changelog-line-for-each-pull-request-2026-12-24)).

Measured on 2026-12-24, main `ae45932`: of the 161 lines under "Unreleased",
156 equal their commit title's description, letter case aside and the task ID
dropped.

## The work

- The line in each pull request and its check in `scripts/pr-check.sh` go.
- The union merge of `CHANGELOG.md` goes if nothing else needs it.
- Step 2 of [release.md](../release.md), which today adds a line a commit
  lacks, becomes the step that writes the release's section from the titles
  of the commits since the last tag, in the form the repository test holds.
  The test of that form stays for released sections.
- Every text that says a pull request has a line changes with it; find them
  with `grep -rni changelog`. On 2026-12-24 they were: AGENTS.md ("Task
  tracking", twice; "Pre-1.0 flow", item 3, which names the changelog as one
  of the three lists); the skills `pr-maintenance`, `review-loop` ("Before
  round 1"), `take-task` (section 5 and the `changelog:` field of its scope
  form, which a repository test requires) and `coordinate-release` (section
  4); the heads of `TODO.md` and `CHANGELOG.md`; the glossary; `docs/harness.md`
  and `docs/testing.md`. The task says what becomes of the scope's field.

## What the task decides

- What stands under "Unreleased" between releases: the lines already there
  stay until the release rewrites the section, or the heading stands empty with
  a sentence.
- Where the commits start while the remote holds no tag (BUILD-T037).
- Whether DOC-T059, "Keep a low-risk pull request's changelog line out of a
  release that main made since", is still needed. Probably not; it stays open
  until this task answers.

## Order and ask first

- Every change to AGENTS.md and to a skill named above is asked first: the
  owner sees the exact words before they merge. The list of three in "Pre-1.0
  flow", item 3, is the owner's and is changed only there.
- It takes a check away, which the owner's answer covers.
- It starts once that item has the words "the rebase list-only" (PR #427) and
  "the push prose-only" (the owner's answer of 2026-12-24 on prose-only
  rounds): both pull requests change `scripts/pr-check.sh`. Neither is a task
  with an entry, so `make status` cannot show this wait.
- Until it is on main, every pull request still writes its line.
