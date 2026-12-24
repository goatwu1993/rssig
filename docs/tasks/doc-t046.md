# DOC-T046 docs: Say in a skill when a change raises the harness's version

Task detail for **DOC-T046** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by [DOC-T043](doc-t043.md).

## Why

[harness.md](../harness.md) holds two rules that no skill names, so a session
that takes a task and reads only `take-task` meets neither:

- when the version rises, and what the pull request then adds to
  [the history](../harness-history.md);
- a pull request that builds an answer listed under the history's "Answered,
  not yet on main" removes the row, whether or not it raises the version.
  BUILD-T008, BUILD-T029 and DOC-T025 each build such an answer.

## The work

Say both where a session meets them, such as where `pr-maintenance` builds the
commit, or have `make pr-check` fail; name the history in
`coordinate-release`.

A candidate step, as no rule says it today: the pull request that records an
owner's answer about the harness adds its row to the history's "Answered, not
yet on main". A repository test holds it, if one can tell such an answer from
another.

## Open

Whether a change to a rule that a document holds, one AGENTS.md or a skill
sends a session to (testing.md "Measured figures", the checklist of
[release.md](../release.md#release-checklist)), raises the version. It raises
none today.

Whether a new repository check of one task's own data raises the version. The
case: PR #394 (INSPECT-T006) adds `tests/repository/decoded_field_homes.rs`,
which fails when a change removes or renames an assertion, a case or a test
that `tests/decoded-field-homes.tsv` lists and leaves the row as it was.
[harness.md](../harness.md) has the version rise when a change to a checking
script changes what a session does, which can be read to cover it. It was
left unraised (coordinating session, 2026-12-24), on the precedent of PR #391,
whose two new repository checks of CI's jobs bind a session that edits
`ci.yml` or a profile and raised none.
