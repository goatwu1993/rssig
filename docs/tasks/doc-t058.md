# DOC-T058 docs: Add what the sessions of 2026-12-24 reported about reviews

Task detail for **DOC-T058** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Source

What the sessions of PRs #403, #404, #406, #408, #416, #417 and #418 told the
coordinating session when they finished, those of PRs #415, #401, #409, #421
and #423 afterwards, and that session's notes on its own PR #426.
"(reported)" marks what only such a report says; the rest can be read in the pull request's "Review ledger" or in
the repository. Each item names where its change goes. An item another open
task holds is under "Held elsewhere" and is not this task's.

## Before a review

In the `review-loop` skill, "Before a review", but the first:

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

In the `review-loop` skill, "Each review", step 1, where the reviewer's task
is given:

- **`make pr-check` in a detached worktree** prints "NOT CHECKED" for the
  pull request and exits 3. To add: that the reviewer checks out a named
  branch.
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
  (PR #408, round 1: "the signer's report").

## From PR #401 (CLI-T021)

- **Sixteen test findings over rounds 1 to 9 were one thing:** a behaviour
  that a document of the commit states had no test that fails against a broken
  copy. To add, the session's suggestion, before a review: list each sentence
  of new rule text (`docs/cli.md`, `docs/library.md`) with its test and one
  broken copy. By its estimate, rounds 2, 3, 6, 7 and 8 would have been one.
  BUILD-T054 is for repository checks, not product behaviour.
- **The engine's tests did not build without `std`** (round 10), which `make
  quick` does not try. It is the second item of "From PR #415" again; the
  session gives a command for it that takes 20 s: `cargo test -p rssig-engine
  --no-default-features --features verify-core --no-run`.

## From PR #421 (DOC-T057)

Ten rounds, no finding in product code.

- **What the session says could have been caught before a review**, to add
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
  for repository checks, and `tests/spec.rs` is not one. To add, before a
  review: the same for a new test over documents, wherever it lives.
- **Rounds 1 to 3 patched one weakness three times:** the test read Markdown
  by hand. To add: a new test that reads Markdown uses the parser that
  `tests/repository/links.rs` uses, and one that reads a field another test
  reads uses that test's reader (round 4).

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

- Anything above that changes who decides, how a change is reviewed or what
  merges. The rest adds a check or a command, or words a rule more clearly.

## Held elsewhere

Breaking each rule of `scripts/pr-check.sh`: BUILD-T039. Two builds in one
target directory: BUILD-T053 and [doc-t039.md](doc-t039.md). New sentences
against the code, and a new task's text against its sources: DOC-T050. A follow-up's class: [doc-t049.md](doc-t049.md).
That a behaviour is said in one place: [harness.md](../harness.md).
