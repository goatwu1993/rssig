# DOC-T030 docs: Say in AGENTS.md that a CI change is asked first only when it weakens a check or widens what a job may do

Task detail for **DOC-T030** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Owner decision

2026-12-23, in the Claude conversation: "Only when checks weaken
(Recommended)": "A session may add or speed up a check, and tell you, if
nothing runs less often or checks less, rights stay read-only, with no secret
and no new third-party action. Pro: T011, T019 stop waiting. Con: loosens your
2026-12-01 rule; added run time is not asked. Today's daily macOS and nightly
fuzz answers would still be asked: they run less. Changes AGENTS.md."

Until the change merges, the rule of 2026-12-01 holds: every change under
`.github/workflows/` is asked first.

## The work

- [AGENTS.md](../../AGENTS.md#pre-10-flow), items 1 and 2: a change under
  `.github/workflows/` is asked first when a check runs less often or checks
  less, a permission is more than read, or it adds a secret or a new
  third-party action; any other is the agent's, and the owner is told. The same
  words in items 1 and 2 of the proposed file of [doc-t034.md](doc-t034.md),
  which are AGENTS.md's word for word.
- [TODO.md](../../TODO.md#task-ids), "Task IDs", which names "a CI change"
  among what the owner has reserved.
- [release.md](../release.md#proposed-ci-jobs), "Proposed CI jobs", which
  states the rule of 2026-12-01, and TEST-T051's entry, which rests on it
  (does a pinned toolchain check less?). Also
  [pkits.md](../pkits.md#a-ci-job), "A CI job": "the owner decides CI
  changes"; and [build-t027.md](build-t027.md), "and so is a CI change, which
  the owner reserved".
- The markers of the tasks the rule frees, read against its words:
  - **BUILD-T011**: a target more in a step the job has, so that it checks
    more. Freed.
  - **BUILD-T019**: a new job that runs `make pkits`. Freed as long as it uses
    only actions the workflows use already and read permission, as
    `limbo.yml` does for the other corpus.
  - **BUILD-T009**: its proposed job has `contents: write` and drafts a
    release. Stays the owner's.

PR #367 (DOC-T040) edited the same section: read it as it left it.
