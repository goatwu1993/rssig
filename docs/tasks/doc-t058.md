# DOC-T058 docs: Add what the sessions of 2026-12-24 reported about review rounds and the merge turn

Task detail for **DOC-T058** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Source

What the sessions of PRs #403, #404, #406, #408, #416, #417 and #418 told the
coordinating session when they finished, those of PRs #415, #401, #409, #421
and #423 afterwards, and that session's notes on its own PR #426.
"(reported)" marks what only such a report says; the rest can be read in the pull request's "Review ledger" or in
the repository. Each item names where its change goes. An item another open
task holds is under "Held elsewhere" and is not this task's.

## The merge turn

In the `pr-maintenance` skill's commands, the block that merges, and in the
skill's "Merge":

- **The last check does not look at CI.** The command that joins the last
  check to the merge call tests the label, the head and main, and not the
  head's checks. PR #417's session added that test by hand, and so did those
  of PRs #415 and #409 (reported). To add: the test, in the joined command.
- **The number is put in by hand.** PR #409's session: the `<n>` of the merge
  command is replaced by hand (reported). The task says whether the block
  takes the number once.
- **A session told to wait labels itself after ten minutes.** PR #401 did,
  while PR #426 was the known blocker, and gave the label back when asked
  (reported). To add, under "Getting it": a session told to wait, with a
  reason, does not.
- **A low-risk merge moves main under the holder.** PR #429, low risk, merged
  at 15:48 UTC under PR #401's turn, which cost PR #401 another rebase and CI
  run. To add, asked first: a low-risk pull request's merge waits while the
  holder's checks are green ("Ask first" has what the owner said before).
- **A round cannot try the merge call.** No round of PR #418 ran it; its
  first run was the merge. To add: a way to run the joined command that
  prints the call in place of making it.
- **A live line in a block of examples is copied whole.** Round 3 of PR #418
  pasted the block in one piece and reached the merge call through the
  low-risk line, which is a comment now. To add: one sentence at the head of
  the commands file, that a line not meant for every reader is a comment.

A fact for the sixty minutes of the `coordinate-release` skill, section 4:
PR #417 held the label 13.5 minutes, from its label to its merge.

## Before round 1

In the `review-loop` skill, "Before round 1", but the first:

- **The cold-start audit of a rule-text pull request runs before round 1,
  and again after a redesign.** The `coordinate-release` skill, section 6,
  runs it once, on the head marked ready. PR #404: text added for the audit's
  gaps and for a second owner answer was new text for rounds 2 to 4 and 6 to
  8. PR #418 ran two audits before round 1, the second after the first made
  it redesign the rule. To change: section 6's sentence on when it runs.
- **A workflow change gets a table of outcome by step.** PR #406: rounds 1,
  2, 6 and 7 each found an outcome (a cancel, a second attempt, a failed
  upload, a stopped shrink) the step order had not been worked through for.
- **A file a test holds is compared whole from the start.** PR #403: rounds
  2, 3 and 4 each found a broken copy of a workflow that passed, until the
  test compared each action whole.
- **A new check in a script runs once with a very long input and once under
  hostile git settings.** PR #416: rounds 2, 5 and 6 each found a shell
  pitfall in a new block of `scripts/pr-check.sh` (`grep -q` under pipefail,
  an argument over 128 KiB, the caller's diff settings). BUILD-T039 breaks
  each rule of that script; this tries inputs, for every checking script.
- **A fix for a toolchain move is tried on the minimum, the previous and the
  new toolchain before the first push.** PR #426: the first fix passed Rust
  1.101.0 and failed every older one; round 1 found it, and PR #407's session
  reported it. That CI's newer toolchain fails what a session's passes is
  BUILD-T060's; its entry names Clippy, and `make lint-doc` too runs on the
  installed one (reported).

## After the merge

In the `pr-maintenance` skill's "Merge", where a session reports:

- **A point noticed after the merge goes to the coordinating session.** A
  finished session asked the owner whether to open a follow-up pull request
  for a gap in the harness, and no rule covers such a point (reported). To
  add: it goes to the session that started this one; the owner is asked only
  for an ask-first change. Telling the owner what was noticed, as PR #409's
  session says it does, is fine.

## Reviewer subagents

In the `review-loop` skill, "Each round", step 1, where the reviewer's task
is given:

- **`make pr-check` in a detached worktree** prints "NOT CHECKED" for the
  pull request and exits 3. The `pr-maintenance` commands already check out a
  named branch for a recheck. To add: that the reviewer does the same.
- **Temporary directories.** A reviewer's `mktemp -d` directories under
  `/tmp` could not be removed by it (reported). To add: `mktemp -d -p` its
  own directory.
- **Where a reviewer reports.** Reviewers of the sessions of PRs #406 and
  #416 reported to the coordinating session and not to the session that
  started them (reported). To add: that the task names whom it reports to.

## Checks a machine could do

Each named by the session whose rounds found it by hand; the task adds each
as a repository test or a `make pr-check` step, or says why not:

- a list of what a task waits for that differs from that task's entry in
  `TODO.md`; an entry that says "before" another task whose entry does not
  wait for it (PR #417: round 3 found a second copy of such a list that
  round 2's fix had left stale);
- a sentence in an unreleased note that describes what the commit removed
  (PR #408, round 1: "the signer's report");
- a description's `open_points` against its own judgement lines (PR #408,
  reported).

## From PR #401 (CLI-T021)

- **Sixteen test findings over rounds 1 to 9 were one thing:** a behaviour
  that a document of the commit states had no test that fails against a broken
  copy. To add, the session's suggestion, before round 1: list each sentence
  of new rule text (`docs/cli.md`, `docs/library.md`) with its test and one
  broken copy. By its estimate, rounds 2, 3, 6, 7 and 8 would have been one.
  BUILD-T054 is for repository checks, not product behaviour.
- **The engine's tests did not build without `std`** (round 10), which `make
  quick` does not try. It is the second item of "From PR #415" again; the
  session gives a command for it that takes 20 s: `cargo test -p rssig-engine
  --no-default-features --features verify-core --no-run`.
- **The turn and a moving main** (reported): about 97 minutes from "review
  stopped" to the merge, 45 of them CI and round 12; main moved 20 times under
  the pull request, with 9 rebases solved by hand. A further fact for the
  `coordinate-release` skill, section 4.

## From PR #421 (DOC-T057)

Ten rounds, no finding in product code.

- **Three rounds ran for a wording fix alone:** 6, 7 and 9. The session: "With
  the present Stop rule a one-sentence fix costs the same as a code fix." That
  is evidence for what the first item under "Ask first" leaves open. Against it: round 7 found,
  among others, that the new check in `scripts/pr-check.sh` called `paste` in
  a form macOS does not take.
- **What the session says could have been caught before round 1**, to add
  there: wrong lines a person would plausibly write, tried against a new form
  check (rounds 1 to 3; a mutation run shows untested conditions, not missing
  ones); each moved or rewritten section compared sentence by sentence (rounds
  6 and 8); scripts checked for forms macOS lacks (no check does). A new
  task's entry read against `TODO.md`'s rules (rounds 5 and 7) it counts as
  DOC-T050's.

## From PR #423 (DOC-T053)

Nine rounds (reported).

- **Each condition of the new test was broken only after round 5:** 14 breaks
  in about two minutes, which would have shown round 5's gap. BUILD-T054 is
  for repository checks, and `tests/spec.rs` is not one. To add, before round
  1: the same for a new test over documents, wherever it lives.
- **Rounds 1 to 3 patched one weakness three times:** the test read Markdown
  by hand. To add: a new test that reads Markdown uses the parser that
  `tests/repository/links.rs` uses, and one that reads a field another test
  reads uses that test's reader (round 4).
- **Rounds 7, 8 and 9 had no cause in code or tests:** wording fixes and a
  rebase, the changelog line, a renumbering. PR #427 is for the third.

## The count of 2026-12-24

The owner asked what the reviews pick at most. One agent read the "Review
ledger" of each pull request merged from 2026-12-22 (#323 to #420) and placed
each finding by hand; a second recounted the totals. No one checked the
placing row by row; one finding in six has no clear place.

- **The set:** 90 pull requests, 417 rounds, 1,431 findings (65 of them
  dropped and 8 invalid).
- **By place, the largest:** text about tasks (task documents, `TODO.md`, the milestone
  file) 368; repository checks, scripts and workflows 261; the description
  133; test code, cases and fixtures 107; `AGENTS.md` and skills 94; decision
  entries 58; product code 16.
- **Text about tasks, split:** pull requests that, by their title, open
  tasks or record answers ("planning") 154, 97 of them in PRs #368, #373 and
  #375; another existing task's entry or document 99; a new follow-up task
  88; the pull request's own task 19; 8 others.
- **False statements in those follow-up and planning rows:** 91; by a second
  reader's sort, 27 about code, tests or checks, 60 about another task, a
  document, history or the owner's words, 4 other.
- **Rounds:** 353 of the 417 had findings; in 180 of those none was placed in
  product code, tests or checks (46 of the 180 hold one with no clear place).
  8 rounds had nothing but points in a new follow-up task and 18 nothing but
  points in a planning pull request, 26 together; 40 had nothing but points
  in text about tasks of any kind.
- **After a round with findings only in task text, the description or the
  commit message:** 45 pull requests had such a round; in 27 of them more
  rounds followed, 75 in all. Those found 154 points: 116 in task text, the
  description or the commit message; 9 in `AGENTS.md` or a skill (PRs #339,
  #352 and #404); 6 in repository checks (2 fixed, 1 tracked, 2 dropped, 1
  invalid); 10 in other documents and comments; 13 with no clear place; none
  in tests or product code. One of the 9 is a real defect: round 8 of PR
  #352 found that round 6's fix of wording had changed a limit in a skill,
  "which is asked first and was not".

What it suggests, from one reader's placing: a rule on how tasks are written
would save few rounds, so none is proposed. The last item is weak evidence
for the first item under "Ask first", and partly against it: not all 75
rounds followed a push of documents alone (rounds 9 to 11 of PR #374 follow
a fix to a repository check), 19 of them are in the planning pull requests
#368, #369, #373 and #375, and a low-risk pull request now gets no round for
its fix push.

## From PR #415 (CAB-T001)

- **A pull request that numbers entries of existing code changes no
  function**, so `make mutants` over the functions a branch changes has
  nothing to run on. Rounds 1, 2, 3 and 7 each found a CAB check that no
  test held, by mutants made by hand (reported: 53 by the session, then 318
  by a script). `MUTANTS_FILE` now takes a whole file (docs/testing.md,
  "Mutants of the changed functions"), but the tool changes nothing inside an
  `ensure!`, as most of a parser's checks are (BUILD-T063). To add: that such a
  pull request makes that run, and breaks those conditions by hand until then.
- **A test that does not compile without `std`** was pushed after round 3;
  round 4 found "Lint" and "Library features and no_std" red. `make quick`
  does not build the reduced feature sets; `make lint` does. BUILD-T024
  (open) is to add local commands for their tests. To add: the checks before
  a push name `make lint-features` for a change to code or tests under
  `engine/src` (the session's suggestion).

## Ask first

- **Rounds after a push of documents alone: answered for product pull
  requests.** The owner answered
  "Every push, as today" on 2026-12-22 ([doc-t048.md](doc-t048.md), "Already
  answered"), not to be asked again without new evidence. Since then: PR
  #417, rounds 3 to 5 each followed a fix of text or a rebase and found one
  point in text, none and none; PR #408, round 3 followed a push of two
  sentences and a rebase and found nothing; PR #418, rounds 3 and 4 found no
  real defect; the last item of "The count of 2026-12-24". Against it: round
  12 of PR #298 and round 12 of PR #392 each found a reject-to-accept effect
  late, and round 8 of PR #352 found a rule changed by a fix of wording.
  Put to the owner on 2026-12-24 with a count of 93 pull requests, the answer
  was "Product pull requests only (Recommended)": for a pull request that
  changes product code the review stops after a prose-only round, and a
  workflow pull request keeps today's rule. Another pull request carries that
  out, and this task changes nothing for it. Left open: the same for workflow
  pull requests, asked only with new figures ("From PR #421", "From PR #423").
- **"Dropped on purpose:".** The rule that deletes a finished task's document
  gives no place to list a fact left out on purpose, so a reviewer cannot tell
  dropped from lost. PRs #403 and #418 wrote such a line. The description's
  form is the owner's (2026-12-22), so the line is asked first.
- **Scope lines rewritten for the deletion.** No text says whether they need
  a new scope check; a new check before a merge is asked first.
- **A low-risk merge that waits for the holder** ("The merge turn") changes
  what merges: the skill now says that a low-risk pull request waits for no
  turn. Asked on 2026-12-24 whether a low-risk pull request must wait while a
  turn is open, the owner chose no option and typed "but anyway a low can
  ignore rebase and ignore merge window." and "but then a high will be
  difficult to merge?"; the rule stayed. PR #429's merge under PR #401's turn
  is the evidence since then.
- Anything else above that changes who decides, the review rounds or what
  merges. The rest adds a check or a command, or words a rule more clearly:
  skill upkeep ([glossary](../glossary.md)).

## Held elsewhere

Mutants before round 1: [doc-t048.md](doc-t048.md), and for a repository check
[`make break-conditions`](../testing.md#breaking-each-condition-of-a-check).
Breaking each rule of `scripts/pr-check.sh`: BUILD-T039. Two builds in one
target directory: BUILD-T053 and [doc-t039.md](doc-t039.md). New sentences
against the code, and a new task's text against its sources: DOC-T050. A follow-up's class: [doc-t049.md](doc-t049.md).
No round for a renumbering: [doc-t048.md](doc-t048.md), "Ask first". That a
behaviour is said in one place: [harness.md](../harness.md).
