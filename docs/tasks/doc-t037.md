# DOC-T037 docs: Close the gaps a session taking a task met in the cold-start audit of PR #349 (owner decision: it changes a skill)

Task detail for **DOC-T037** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. The task session's prompt of the cold-start audit
([BUILD-T033](build-t033.md), 2026-12-23) found these in text that change did
not make.

## The skills

- The take-task skill, section 3, does not say when the description's "the
  task scope follows" is replaced.
- It asks for a gap in the harness to be fixed or tracked "in your report",
  which comes after the merge.
- The review-loop skill, "Who reviews", fixes the reviewer's effort and not
  the level of `/code-review`.
- [commands.md](../../.claude/skills/pr-maintenance/commands.md) has no
  command that reads a pull request's description, or finds the number of a
  branch's pull request, which a take-over and every ledger update need.
- Its wait for CI can run an hour, past what one foreground shell call may,
  and its merge line needs variables a new shell has lost.
- Nothing says whether a session may push a file under `.github/workflows/`.

## BUILD-T008

- Its job has no run on 1.89.0 against current main: a red job makes it a
  code change or an MSRV raise, so run the commands before asking.
- Who writes and merges the CI change after a yes is not said.

## BUILD-T034

- Whether a skill names its rename script is asked first, and its entry does
  not say so.
- A rename may change only lines the branch adds, since main's task has the
  same number.
- The script's test cannot write an ID at or past the next number
  (`tests/repository/tasks.rs`).
- A union merge can interleave wrapped changelog bullets, which a test for a
  repeated entry does not see.
