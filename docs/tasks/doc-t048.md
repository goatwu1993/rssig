# DOC-T048 docs: Add the checks the LIMIT-T052 review named

Task detail for **DOC-T048** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by [DOC-T043](doc-t043.md).

## Source

What sessions reported on 2026-12-23, passed on by the coordinating session,
which did not verify it:

- the report of the session that worked LIMIT-T052 (PR #371): six review
  rounds, no finding in product code, one test gap, three wrong figures, and
  wording findings in five of the rounds. The pull request's "Review ledger" is
  the record of its rounds;
- two later proposals of the session working the limit tasks, made after
  PR #384, which the session of CMS-T014 confirmed on PR #376. They are the two
  under "Ask first".

## The candidates

Each is a check or a line to add, for this task's session to weigh. None is on
main, unless its item says that a part is. AGENTS.md "Pre-1.0 flow" asks first
before a change to AGENTS.md or a skill that is more than
[skill upkeep](../glossary.md), and the owner reserved CI changes
([release.md](../release.md#proposed-ci-jobs)).

- **The scope's paths.** A check in `make pr-check` that would compare the
  paths of the scope's `changes` with `git diff --name-only origin/main...HEAD`
  and name the difference (`scripts/pr-check.sh` reads none of `changes`
  today). `changes` is prose with paths in it, so the check needs a rule for
  what counts as one. The report counts two findings of this kind. The
  description of PR #388 records three gaps of its scope check, "`changes`, two
  items of `done_when`", at `d9f4d1d`; the first is of this kind if it was a
  path, which the description does not say.
- **The form of a new entry.** A repository test to add, for a new `TODO.md`
  entry: its type and title, at most a few lines, and a link to a document that
  exists. Today `tests/repository/tasks.rs` holds its ID, and
  `tests/repository/links.rs` fails on a link to no file. TEST-T054, open,
  takes the form and the three lines.
- **Figures in prose.** A rule or a test to add: every figure in the prose of a
  task's record stands in one of its tables. It would go in docs/testing.md
  "Measured figures" or under `tests/repository/`. The report counts three
  reprints on #371, each of which left stale figures in prose. TEST-T055, open,
  takes counts of tests, cases and fixtures alone.
- **A helper for figure tests.** One helper to add for the tests that measure
  figures, which runs a child process and reads its peak from the start. Today
  `engine/src/tests/set_aside_figures.rs` takes `reset_peak`, `peak` and
  `processor_time` from `bundle_report_figures.rs` and starts its child itself,
  and `held_memory.rs`, `set_order.rs` and
  `engine/src/trust/listed_points/tests.rs` read `VmHWM` on their own.
- **Mutants before round 1.** A line to add to the `review-loop` skill's
  "Before round 1": a mutation run over the changed production lines.
  BUILD-T035, open, adds the run and documents it in docs/testing.md; the
  skill's line is what it does not name. The report's one test gap was found by
  mutating by hand.

The report also names a cost and proposes no check for it: "judged at the head
that merges" needed a third figures judgement after a push of documents and a
test. The task's session weighs it too.

## Ask first

Each is asked first, for the reason it gives, so this task's session puts it
to the owner (the `owner-question` skill). Nothing is decided here.

- **Ask: a task's number at the claim.** Hand out a task's number when the task
  is claimed, so that it is not settled only as its pull request merges. PR #384
  is reported to have renumbered three times, twice after its review had
  stopped; its ledger shows its follow-up's number moving twice. DOC-T044,
  open, which is to derive the next number from the task files, bears on it. It
  is asked first because it replaces a step that AGENTS.md "Task tracking" and
  the `pr-maintenance` skill give (a new task takes its number in the commit
  that adds it) and changes the claim of the `take-task` skill, which is not
  skill upkeep.
- **Ask: no round for a renumbering.** On a high-risk pull request, a rebase
  whose only change is a renumbering or a neighbouring list row gets no further
  round. Witnesses: PR #384, and PR #376, where a neighbouring `TODO.md` row
  is reported to have changed in a rebase and cost a whole round. PR #382
  (DOC-T042) carries an answer for low-risk pull requests only, "Skip
  list-only conflicts (Recommended)", so this is not covered by it. The owner
  did not take a near offer on 2026-12-22, that a rebase which moves only
  context lines leaves the commit unchanged
  ([DOC-T026, question 3](doc-t026.md#the-questions-and-their-outcome)). It is
  asked first because it changes the review rounds.

## Already answered

Not to be asked again without new evidence:

- the report proposes that a push of documents alone, after a round with no
  finding in code or tests, gets no whole-PR round on a high-risk pull request.
  The owner answered "Every push, as today" (2026-12-22,
  [record](doc-t027.md#the-owners-answers)); version 7 of the harness later
  freed a low-risk pull request's fixes only;
- it proposes a merge window, or a merge when main moved only outside the
  verdict inputs. The owner answered "Never: keep one at a time" (2026-12-23,
  [DOC-T047](doc-t047.md)), which keeps the window and no such merge.
