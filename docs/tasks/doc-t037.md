# DOC-T037 docs: Close the gaps a session taking a task met in the cold-start audit of PR #349 (owner decision: it changes a skill)

Task detail for **DOC-T037** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. The task session's prompt of the cold-start audit
(BUILD-T033, 2026-12-23) found these in text that change did
not make; the last section is from a later audit.

## The skills

- The take-task skill, section 3, does not say when the description's "the
  task scope follows" is replaced.
- It asks for a gap in the harness to be fixed or tracked "in your report",
  which comes after the merge.
- The review-loop skill, "Who reviews", fixes the reviewer's effort and not
  the level of `/code-review`.
- The wait for CI in
  [commands.md](../../.claude/skills/pr-maintenance/commands.md) can run an
  hour, past what one foreground shell call may, and its merge line needs
  variables a new shell has lost, as do its other blocks that use `$slug`,
  `$work` or `$title`: say to set them in each call, and to run the wait in the
  background (the audit of PR #407).

## BUILD-T008

- Its job has no run on 1.89.0 against current main: a red job makes it a
  code change or an MSRV raise, so run the commands before asking.

## From the cold-start audit of PR #416

- The take-task skill, section 2, makes the claim's title from the entry's
  type and title; the pr-maintenance skill says not to copy the title, and
  `make pr-check` wants a lower-case start.
- Neither the take-task nor the review-loop skill says what to do where a
  subagent cannot start or takes no `effort`.
- BUILD-T035 does not say whether a surviving mutant is fixed, tracked or
  dismissed, or whether the run becomes a step of the review-loop skill;
  DOC-T048 weighs such a step too, over changed lines and not whole functions.
- BUILD-T009's question does not name `actions/download-artifact`, or whether
  the archives go to a draft release.
- LIMIT-T032's entry does not say which of its figures go, nor its bound under
  "Measured figures"; the recommendation is in
  [limit-t027.md](limit-t027.md).
