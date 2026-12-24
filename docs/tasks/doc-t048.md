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
  PR #384, which the session of CMS-T014 confirmed on PR #376. They are the
  first two under "Ask first";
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
main, unless its item says that a part is. AGENTS.md "Pre-1.0 flow" asks first
before a change to AGENTS.md or a skill that is more than
[skill upkeep](../glossary.md), and before some changes to
`.github/workflows/`.

- **The scope's paths.** A check in `make pr-check` that would compare the
  paths of the scope's `changes` with `git diff --name-only origin/main...HEAD`
  and name the difference (`scripts/pr-check.sh` reads none of `changes`
  today). `changes` is prose with paths in it, so the check needs a rule for
  what counts as one. The report counts two findings of this kind. The
  description of PR #388 records three gaps of its scope check, "`changes`, two
  items of `done_when`", at `d9f4d1d`; the first is of this kind if it was a
  path, which the description does not say. The ledger of PR #394
  (INSPECT-T006) has two more: in rounds 2 and 8 the scope's `changes` left
  out changes the commit made to `docs/tasks/limit-t043.md`, a file the list
  already named, which a comparison of paths alone would not have shown.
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
  The LIMIT-T056 report asks that one helper also fail a run unless every
  row's child process exits 0, every row names its expected outcome and a
  filter matched at least one row; it says people found all three missing
  (reported). Today `held_memory_figures` fails on a child that does not exit
  0, through `each_in_its_own_process` in that `tests.rs`, and on an
  `RSSIG_FIGURE_ONLY` that matches no row; it asserts each row's expected
  outcome with only the 64 reports left, and no outcome under today's
  counters.
  `set_aside_figures` and `bundle_report_figures` name no expected outcome,
  pass on a filter that matches no row, and print "did not finish" for a child
  that printed no row, and pass. The doc comment of `bundle_report_figures`
  gives that line as what a row over the memory limit prints, so failing on it
  changes how that test is run. `set_order_figures` and the figure tests of
  `listed_points/tests.rs` fail on a child that does not exit 0 and read no
  filter.
- **Mutants before round 1.** A line to add to the `review-loop` skill's
  "Before round 1": a mutation run over the changed production lines.
  BUILD-T035, open, adds the run and documents it in docs/testing.md; the
  skill's line is what it does not name. The report's one test gap was found by
  mutating by hand.
- **A bound quoted in several documents.** A repository test to add: the
  sentence between two markers is identical wherever it is quoted. Today
  `tests/repository/harness.rs` holds quotations of AGENTS.md and
  docs/testing.md alone and `tests/repository/names.rs` holds names
  ([harness.md](../harness.md#write-less-check-by-machine)); no check in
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
- **The line count of a refused field.** `make pr-check` would say how many
  lines it counted. Today `scripts/pr-check.sh` prints "a field over five
  lines that is not a list, in the", then `message` or `description` and the
  field's first line, and no count. The LIMIT-T056 report says the rule failed
  twice on a follow-ups paragraph (reported).
- **A report of an older head.** `make pr-check` would say that the
  description's verdict report names an older head with the same inputs. Today
  the script fails a report that names no inputs, or other inputs than the
  head's (`scripts/verdict-inputs.sh`); it does not compare the report's head,
  and says nothing when that head is older
  ([Checks before a push](../testing.md#checks-before-a-push)). The
  LIMIT-T056 report says it computed the digest by hand to know it could keep
  the report (reported).
- **What a record says of CI runs.** A line to add to docs/testing.md
  "Measured figures" or to the take-task skill's [scope
  form](../../.claude/skills/take-task/scope.md): a record that cites CI runs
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
  the code against the code before round 1, and its description lets this
  task's session take it as one more candidate.

The report also names a cost and proposes no check for it: "judged at the head
that merges" needed a third figures judgement after a push of documents and a
test. The task's session weighs it too.

The LIMIT-T056 report names another cost, which is no candidate here: two of
its five rebases came from low-risk merges landing mid-review (reported).
No rule makes a low-risk pull request wait
([version 14](../harness-history.md#14-a-high-risk-pull-request-merges-on-its-turn-a-label-2026-12-24) has what the
owner said to that); the report says such a rule, had it existed earlier, would
have saved the two.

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
  is reported to have changed in a rebase and cost a whole round. Reported
  too: rounds 7 and 11 of PR #374 each followed a rebase that changed only
  context lines; round 7 found a false statement in `docs/testing.md` and in a
  failure message (fixed), round 11 one wording point (dropped), as its review
  ledger says. PR #382
  (DOC-T042) carries an answer for low-risk pull requests only, "Skip
  list-only conflicts (Recommended)", so this is not covered by it. The owner
  did not take a near offer on 2026-12-22, that a rebase which moves only
  context lines leaves the commit unchanged
  ([offered and not taken](../harness-history.md#offered-and-not-taken)). The risk
  named then: round 12 of PR #298, run for such a rebase, found a reject-to-accept
  effect that had been there since round 1. It is asked first because it changes
  the review rounds.
- **Ask: a verdict report pending CI.** Let the description say that the
  report is pending CI for a head, in a form `make pr-check` accepts. Today
  the `pr-maintenance` skill ("Title and description") has a push that changes
  the report's inputs take the section out and paste CI's report when the
  head's checks have finished, round 1 excepted, and `scripts/pr-check.sh`
  fails a description with a "Verdict report" heading and no line that names
  inputs. The LIMIT-T056 report counts three round trips on PR #386, each a
  description edit, a `make pr-check` and a PATCH, and says such a form would
  remove two of the three steps (reported). It is asked first because
  AGENTS.md "Pre-1.0 flow", item 3, says: "A PR that may change what rssig
  accepts or rejects carries the output of `make verdict-report` (every case
  whose verdict it moves, reject-to-accept first; it covers what the cases
  run, see docs/testing.md), as CI made it for the head, in its description
  before review starts." A new form would also replace a step of the skill,
  which is not skill upkeep.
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
  quick` form would also change AGENTS.md "Commands", which reads "`make
  quick`: formatting, lockfile drift, the repository checks and Clippy", and a
  change to AGENTS.md is asked first; and it would put a part of `make lint`,
  which is CI's, before a push. For context, not as an answer: the owner
  typed, the same day, about a session's run of the complete suite before
  a push, "why still runni g locl check. remote check at ci is enough".

## Already answered

Not to be asked again without new evidence:

- the report proposes that a push of documents alone, after a round with no
  finding in code or tests, gets no whole-PR round on a high-risk pull request.
  The owner answered "Every push, as today" (2026-12-22,
  [version 5](../harness-history.md#5-a-task-scope-and-a-session-with-no-memory-2026-12-22-to-2026-12-23)); version 7 of the harness later
  freed a low-risk pull request's fixes only;
- it proposes a merge window, or a merge when main moved only outside the
  verdict inputs. The owner answered "Never: keep one at a time" (2026-12-23,
  [version 14](../harness-history.md#14-a-high-risk-pull-request-merges-on-its-turn-a-label-2026-12-24)), which keeps the window and no such merge.
