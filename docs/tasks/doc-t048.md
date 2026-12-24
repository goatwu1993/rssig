# DOC-T048 docs: Add the checks the LIMIT-T052 review named

Task detail for **DOC-T048** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by DOC-T043 (PR #383).

## Source

What sessions reported, the first two bullets on 2026-12-23. The coordinating
session passed on the first three, which it did not verify, and saw the fourth
itself:

- the report of the session that worked LIMIT-T052 (PR #371): six review
  rounds, no finding in product code, one test gap, three wrong figures, and
  wording findings in five of the rounds. The pull request's "Review ledger" is
  the record of its rounds;
- two later proposals of the session working the limit tasks, made after
  PR #384, which the session of CMS-T014 confirmed on PR #376. One is the
  first under "Ask first";
- the report of the session that worked LIMIT-T056 (PR #386, merged as
  `f33acaf` on 2026-12-24), sent on 2026-12-24: four review rounds, no finding
  in product code, five test gaps, a stated bound false twice, about twelve
  stale statements and one red Lint check, as reported. The pull request's
  "Review ledger" is the record of its rounds;
- what the coordinating session itself saw over the review rounds of PR #391
  (BUILD-T051): after round 1 no defect in the workflow, the setting or the
  tests, while later rounds found sentences that claimed more than the CI runs
  they cited showed. That pull request's "Review ledger" is the record.

The last two stand in this task, whose title names the LIMIT-T052 review
alone, because they name checks of the same kinds. Below, "the report" is that
of LIMIT-T052; a later one is named.

## The candidates

Each is a check or a line to add, for this task's session to weigh. None is on
main, unless its item says that a part is. The `owner-question` skill, "What is
asked first", says which are asked.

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
  The LIMIT-T056 report asks that one helper also fail a run unless every
  row's child process exits 0, every row names its expected outcome and a
  filter matched at least one row; it says people found all three missing
  (reported). Today `held_memory_figures` fails on a child that does not exit
  0, through `each_in_its_own_process` in that `tests.rs`, and on an
  `RSSIG_FIGURE_ONLY` that matches no row; it asserts each row's expected
  outcome with only the 64 reports left, and no outcome under today's
  counters.
  `bundle_report_figures`, `set_aside_figures` and `set_order_figures` share
  `each_row` of `set_aside_figures.rs`: every row names its
  expected outcome, under today's counters too, and when all have run the test
  fails for one that ends otherwise, does not exit 0 or prints no row; a filter
  that matches no row fails the first two, and the third reads none. The figure
  tests of `listed_points/tests.rs` fail on a child that does not exit 0, name
  no outcome (TEST-T067) and read no filter.
- **A bound quoted in several documents.** A repository test to add: the
  sentence between two markers is identical wherever it is quoted. Today
  `tests/repository/harness.rs` holds quotations of AGENTS.md and
  docs/testing.md alone and `tests/repository/names.rs` holds names
  ([harness.md](../harness.md#forms)); no check in
  [Repository checks](../testing.md#repository-checks) compares marked copies.
  The bound of LIMIT-T056 is worded in
  [verification-budgets.md](../verification-budgets.md) and in the documents of
  LIMIT-T027, LIMIT-T049 and LIMIT-T056, not in the same words in each. The
  LIMIT-T056 report says each fix of its claim left the older wording in three
  to five documents, which the next round found, and that this test would have
  caught every stale copy (reported).
- **What a bound may cover.** A line to add to docs/testing.md "Measured
  figures": a bound claims only what its rows vary, and anything else a file
  can hold is named as outside it, with a task. Today the section says of the
  bound: "Its task text states the bound each figure must meet, before the
  figure is measured", and has the judge say "whether the bound itself is one
  to accept"; it does not say what a bound may claim beyond its rows. The
  LIMIT-T056 report says its bound was false twice, having been inherited from
  LIMIT-T049, which had measured only certificate fillings from 1 MB up, and
  that such a line would have saved two judgements (reported).
- **What a record says of CI runs.** A line to add to docs/testing.md
  "Measured figures" or to the [description's
  form](../../.claude/skills/pr-maintenance/SKILL.md): a record that cites CI runs
  claims only what its table holds, by run id, puts no count of runs in prose
  and says that later runs are not in it. Neither file says so today. Beside
  "Figures in prose", it covers comparisons and causes drawn from runs, and
  "What a bound may cover" asks the like of a bound. On PR #391, as reported,
  one more run made a count of runs false (round 4), "was the longest of the
  checks" held only of the tabled runs (round 5), and a tabled run disproved
  the condition BUILD-T052's document gave for a split to gain, while a cost
  was put on the wrong one of two settings (round 6); what stopped it was a
  direction to write so, not a check. Pull request #396, open when this was
  written, adds a neighbouring task, to read each sentence a change adds about
  the code against the code before a review, and its description lets this
  task's session take it as one more candidate.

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
  is asked first because it replaces a step of the `pr-maintenance` skill (a new
  task takes its number in the commit that adds it) and changes the claim of the
  `take-task` skill.
- **Ask: `make lint-doc` before a push.** Run it in `make quick`, or rustdoc
  for the default feature set from `make pr-check` when `engine/src` changed
  (about two minutes, reported). Today `make lint-doc` is a part of `make
  lint`, which CI runs. The LIMIT-T056 report's witness is one red Lint check,
  in six pushes after the first (reported). That check, on head `d5651d0`,
  failed in the `rssig-engine --no-default-features` run of `make lint-doc` on
  two unresolved links to `readable`, which the default feature set compiles,
  so rustdoc for that set would not have caught it. It is asked first because
  the owner's answer "CI runs the heavy checks (Recommended)" (2026-12-23,
  `docs/tasks/doc-t040.md` at commit `019386d`) is an option whose description
  names the commands a session runs before a push, "Before a push a session runs only make quick,
  the tests for what it changed and make pr-check", and both forms keep those
  three and change what one of them holds; the question put to the owner named
  the complete suite and the verdict report, not rustdoc or lint. The `make
  quick` form would put a part of `make lint`, which is CI's, before a push. For context, not as an answer: the owner
  typed, the same day, about a session's run of the complete suite before
  a push, "why still runni g locl check. remote check at ci is enough".
