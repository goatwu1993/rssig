# DOC-T040 docs: Let a pull request's risk decide its review and its rebase, and run the heavy checks in CI

Record of **DOC-T040**, finished in PR #367.

The owner, in the Claude conversation on 2026-12-23, answered two selection
prompts, and a third on where the change lands.

1. "Should a pull request's risk decide how much review it gets and whether
   it must rebase onto the latest main? High risk = product code
   (engine/src, src), a case, a fixture, an acceptance entry, AGENTS.md, a
   skill, or a checking script. Low risk = everything else (other documents
   and tests)." The owner chose "Risk decides both (Recommended)", whose
   description read: "Low-risk PR: one review round, fixes checked by the
   test suite and make pr-check, and it merges on green CI without rebasing
   when git reports no conflict. High-risk PR: today's full loop on the
   latest main. Pro: today's five document and test tasks would have taken
   5 rounds instead of 15 and no rebases. Con: reverses 'Every push, as
   today' for low-risk PRs; a mistake a fix introduces in a document goes
   unreviewed; main may briefly carry a stale sentence." Not chosen: "Risk
   decides review only" and "Keep today's rules".
2. "Where should the heavy checks run? Today a session runs the full test
   suite (about 10 minutes) and, when a verdict may move, make
   verdict-report before every push; CI then runs the suite again (5.9
   minutes), and each review round runs it a third time. The verdict report
   is not in CI at all." The owner chose "CI runs the heavy checks
   (Recommended)", whose description read: "Add a verdict-report job to CI
   on pull requests. Before a push a session runs only make quick, the
   tests for what it changed and make pr-check; reviewers read CI's result
   and stop re-running the suite. Pro: removes two of three full runs per
   head and frees the session's four cores. Con: a failure the full suite
   would have caught locally costs a 15-minute CI round trip; changes
   AGENTS.md's TDD steps and adds a CI job." Not chosen: "Only the verdict
   report moves" and "Keep as is".
3. "Should the risk rule and the CI-runs-heavy-checks rule be added to PR
   #352, or land as the next PR? #352 has used 8 of its 10 review rounds
   and is about an hour from merging if rounds 8 and 9 are clean." The
   owner chose "Next PR, written now (Recommended)".

The same day, typed in that conversation about a session's run of the
complete suite before a push: "why still runni g locl check. remote check
at ci is enough", and then "tell worker sessions to skip local check too".
So the second answer held for this pull request's own pushes.

## Task scope

```yaml
outcome: >-
  A pull request's risk class decides its review rounds and whether it is
  rebased before it merges, and CI runs the complete suite and the verdict
  report for each pushed head; before, every pull request had the full loop
  on the latest main and a session ran both before every push.
changelog: none
changes:
  - "`docs/glossary.md`: rows for the risk class (high and low, in the
    owner's words quoted above this block) and for a checking script, the
    one place either is defined; the \"review round\" row gives a low-risk
    pull request one round, and another for a change that is no fix"
  - "AGENTS.md, \"Commands\": which commands a session runs before a push
    and which are CI's"
  - "AGENTS.md, \"Pre-1.0 flow\", item 3: the review and the merge by risk
    class, with which change to a low-risk commit gets a further round,
    and the verdict report as CI made it for the head"
  - "AGENTS.md, \"Required TDD workflow\", steps 5 and 6: before a push the
    tests of what changed, `make quick` and `make pr-check`; the complete
    suite, `make lint` and the verdict report in CI"
  - "`.claude/skills/review-loop/SKILL.md`: its opening count of rounds;
    \"Before round 1\" step 1 (the report is CI's); \"Each round\" step 1 (a
    round starts at the push, beside CI; its reviewer runs no suite, reads
    the head's check runs and CI's verdict report before it reports, and
    confirms the risk class first), step 2 (no round is judged before the
    head's checks have finished) and step 6 (it names no re-run and points
    to the take-task skill's section 5, which finishes DOC-T021; a round's
    fixes and a red check's go in one push); \"Stop\" (a low-risk pull request has one
    round; only the fixes of a round's findings go without a round; any
    other change, a rebase for a conflict included, gets one, and one that
    makes it high risk moves it to the full loop)"
  - "`.claude/skills/pr-maintenance/SKILL.md`: its description; \"One
    commit\" (the reset goes to the merge-base, since a reset to main on a
    branch main has moved past stages the undoing of what main merged);
    \"Branch\" (who rebases, and the checks before a push); \"Title and
    description\" (the report field; the order for a push that changes the
    report's inputs: take the section out, push and start the round,
    paste CI's report when the head's checks have finished, run `make
    pr-check` again, then judge the round and merge or fix; a ledger line
    for a push no round reviewed); \"Merge\" (by risk class; the pasted
    report CI's for the head and `make pr-check` passing with it; after a merge without a rebase, main's checks of the
    merge commit, a failure fixed at once in a pull request of a new task,
    a cancelled macOS job and a replaced run not being one)"
  - "`.claude/skills/pr-maintenance/commands.md`: the latest-main check is a
    high-risk pull request's; GitHub's answer on a conflict; the wait for CI
    takes a commit and is run before a round is judged too; CI's verdict
    report read from its job's log without the time each line starts
    with, and not at all when the log lacks the line that ends it; main's
    checks of a merge commit"
  - "`.claude/skills/take-task/SKILL.md`, sections 3, 5, 6 and 7, and
    `.claude/skills/take-task/scope.md`: the optional field `risk` (absent
    means high), the checks before a push (a claim's include `make
    pr-check`), what the class decides, and a taken-over branch rebased
    where pr-maintenance says"
  - "`tests/repository/harness.rs`: the form of `risk`, `low: <reason>` or
    `high: <reason>`, started on the key's line in double quotes"
  - "`scripts/pr-check.sh`: the class, from the scope's `risk` as the head
    holds it or, for a commit of no task, low unless it changes
    `tests/decision-claims.json` or a decision index listed before the
    commit or by it, and high where none is listed; a floor from the
    commit's paths against its merge-base, a renamed file under both names
    and a name outside ASCII as it is (`engine/src` and `src` whole, what
    else `scripts/verdict-inputs.sh` lists, an AGENTS.md, CLAUDE.md or
    CLAUDE.local.md and all of a `.claude/` in any directory, a checking
    script as the glossary
    lists them, and a symbolic link added, changed or removed); a path
    list git cannot make leaves the commit high; a scope that says low
    over such a path fails; main having moved fails a high-risk commit and
    a branch that shares no commit with main, and a low-risk one only when
    git does not merge the two; a failed verdict report is answered by
    CI's, not by a run in the session"
  - "`tests/repository/pr_check.rs`: `a_branch_main_has_moved_past_fails`
    is the high-risk case; new tests of the low-risk case, of a scope that
    says high or nothing or is not committed, of a conflict, of a branch
    with no commit of main's, of a commit of no task with and without a
    list of indexes, of each path of the floor, of a renamed file, of a
    symbolic link, of a path list git cannot make, and of the workflow
    against the command that reads its log"
  - "`.github/workflows/verdict.yml` (new): a workflow on pull requests
    alone, so main has no skipped run of it, whose job checks out the head
    with its history, runs `make verdict-report` against the base branch
    and ends the report with a line the log is read up to"
  - "`docs/testing.md`: \"Development cycle\" and \"Checks before a push\"
    (what runs where; the branch row and a row for the risk class),
    \"Verdict report\" and \"CI\" (the new workflow), and the row of the
    repository checks"
  - "`docs/harness.md`: a section on the risk class and where checks run,
    with the owner's two answers"
  - "TODO.md: the entries of DOC-T021 and DOC-T028 leave; what
    this change makes false in the entry of BUILD-T022 (the command that
    picks pre-push checks) is corrected, and nothing else in it; DOC-T042
    is opened for the question left to the owner"
  - "`docs/tasks/build-t022.md` and `docs/tasks/doc-t039.md`: what each
    says of DOC-T021 and DOC-T028, which this change finishes; the first
    also says which part of its design is read as superseded"
  - "`milestones/0.4.0.txt`: `required DOC-T040`"
  - "`docs/tasks/doc-t040.md` (new): this record"
must_not_change:
  - "any verdict, any JSON a result carries, anything under `engine/` or
    `src/`, any case or fixture"
  - "items 1, 2 and 4 of AGENTS.md \"Pre-1.0 flow\": who decides"
  - "for a high-risk pull request: the ten rounds and two extra, every rule
    of \"Stop\", which push reopens a review, and the merge on the latest
    main"
  - "for a low-risk pull request: each of its rounds reviews the commit
    whole, and its findings are judged, fixed or tracked as today"
  - "what item 3 asks of every merge: no unanswered ask-first change, green
    checks (the new job among them, the fuzz job the one that may still
    run), and the owner told"
  - "who reviews: the model by effect (review-loop, \"Who reviews\")"
  - "what `make verdict-report` compares and prints
    (`scripts/verdict-report.sh`, `scripts/verdict-inputs.sh`), and that a
    pull request that may change what rssig accepts carries the report
    before review starts"
  - "every failure `make pr-check` gives a high-risk commit today, and its
    exit codes"
  - "one task, one pull request, one commit, merged by squash with a
    written message; the cold-start audit for a change to AGENTS.md or a
    skill; the judgement under \"Measured figures\""
  - "`.github/workflows/ci.yml`: the jobs CI has today and what each runs;
    `make quick` and `make lint`"
  - "the entry and the document of a task an open pull request holds"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "in `tests/repository/pr_check.rs`: a commit of documents whose scope
    says low passes when main has moved past it
    (`a_low_risk_commit_main_has_moved_past_passes`), and the same commit
    fails with a scope that says high or gives no `risk`; one git does not
    merge with main fails; a scope that says low fails over each path of
    the floor (`a_scope_that_says_low_fails_over_a_path_that_is_high`) and
    over a file moved out of one
    (`a_file_moved_out_of_a_high_path_still_makes_the_commit_high`)"
  - "each rule of `scripts/pr-check.sh` this task adds or changes is broken
    in turn and a test fails for each; the run is listed under \"Checks\""
  - "`the_workflow_makes_the_report_the_command_reads` fails when the
    workflow loses the head's history or the line that ends its report"
  - "`cargo test --locked --test repository` and `make quick` pass"
  - "the CI run of this pull request shows the job \"Verdict report\" green,
    and its log holds `base: merge-base of` and `head: <the head>, inputs
    <digest>` with the digest `scripts/verdict-inputs.sh . HEAD` prints"
  - "the command `.claude/skills/pr-maintenance/commands.md` gives prints
    that report from the job's log in a cloud session, and a description
    that holds it passes `make pr-check`"
  - "`git show HEAD -- AGENTS.md` shows changes in \"Commands\", item 3 of
    \"Pre-1.0 flow\" and steps 5 and 6 of \"Required TDD workflow\", and
    nowhere else"
  - "a reading of item 3, the glossary rows and the three skills against
    the owner's two chosen descriptions, quoted above this block, finds
    nothing freed beyond them; no test fails on wrong wording there"
  - "CI's runs of the head rebased onto main are green: `cargo test
    --locked`, `make lint` and the others it runs, which no session ran
    for this pull request (the owner's words above this block)"
  - "the cold-start audit of the coordinate-release skill's section 6 ran
    on the head marked ready, and each thing it reported ended as a fix or
    a task"
ask_first: >-
  answered 2026-12-23: "Should a pull request's risk decide how much review
  it gets and whether it must rebase onto the latest main?" The owner chose
  "Risk decides both (Recommended)". "Where should the heavy checks run?"
  The owner chose "CI runs the heavy checks (Recommended)".
depends_on: [DOC-T038]
touches: [BUILD-T022, BUILD-T024, BUILD-T034, BUILD-T039, BUILD-T040, DOC-T021, DOC-T025, DOC-T028, DOC-T030, DOC-T034, DOC-T035, DOC-T037, DOC-T039, TEST-T032]
review: "sonnet: AGENTS.md, three skills, a checking script, its tests and a workflow; nothing under engine/src or src, no case, fixture or entry, and no verdict moves"
risk: "high: AGENTS.md, three skills, a checking script and a workflow"
milestone: 0.4.0
checked_against: c60f674 2026-12-23
open_points:
  - "whether a low-risk pull request's rebase for a conflict may go
    without a round: DOC-T042 holds the question for the owner; until
    then it gets one, the strict reading of the owner's words"
```

## What CI's runs of this pull request showed

On five heads of PR #367 (`ee7b494`, `a7026ff`, `83e20cc`, `783e399`,
`40c9123`) the "Verdict report" job took 4.5 to 8.9 minutes, and "Library
features and no_std", the longest job but the fuzz job, 8.2 to 15.5 on the
same heads.
So the new job did not lengthen the wait for green
(`gh api "repos/<owner>/<name>/commits/<head>/check-runs"` gives the
times).

## Decided without asking

Points beyond the owner's words, each listed in the description:

- The class is named by the scope's `risk` and confirmed by the reviewer; a
  script holds only a floor, since paths cannot tell an entry that pins
  acceptance from another. Absent, the field means high, so no open scope
  changes class.
- The floor counts as product code all of `engine/src` and `src`, their
  test-only sources and comments included, and what else
  `scripts/verdict-inputs.sh` lists: the manifests, the lock file, the case
  schema and the specification runner.
- A checking script is `scripts/`, `tests/repository/` with
  `tests/repository.rs`, `tests/manifest.rs`, a makefile under any name
  `make` reads, all of `.github/`, `.cargo/`, a `build.rs`, and the
  detached crates `fuzz/`, `limbo/` and `pkits/` whole.
- The floor is stricter than the owner's list in four places, each of
  which only makes more paths high: all of a `.claude/`, in any
  directory, and not the root's skills alone (its settings can add hooks
  and permissions); all of `.github/` and not the workflows alone; an
  `AGENTS.md`, `CLAUDE.md` or `CLAUDE.local.md` in any directory (a
  session reads nested ones as instructions too); and a symbolic
  link the commit adds, changes or removes anywhere (it can stand for a
  high path under another name). `.gitattributes`, `scopes.yml` and
  `engine/tests/` stay as the owner's list leaves them.
- AGENTS.md item 3 holds the owner's list of what is high risk, in the
  words of their answer of 2026-12-23, so that only an ask-first change
  can narrow it; the glossary keeps the detail. It records that answer and
  asks nothing new.
- `docs/tasks/build-t022.md` marks as superseded the owner's decisions of
  2026-12-09 that pick steps from the changed files (`make check` as that
  command, the map, the plan, the planner, two map rules). The answer of
  2026-12-23 names none of them: it is the agent's reading of "CI runs
  the heavy checks".
- DOC-T028, marked "(owner decision)", leaves as settled: what a rebase
  runs again is said by the pr-maintenance skill's "Branch" and "Title and
  description" as this change writes them, and how a merge is known not to
  wait for the fuzz job by the wait for CI in that skill's commands.md (on
  main since PR #344) and AGENTS.md item 3. No ask-first change is left in
  it. Its `if-ready` line stays in the milestone file, which deletes no
  line: a task with no open entry counts as done.
- So are the toolchain file (`rust-toolchain.toml`, `rust-toolchain`) and
  Clippy's and rustfmt's configuration (`clippy.toml`, `.clippy.toml`,
  `rustfmt.toml`, `.rustfmt.toml`), in any directory: each decides what a
  check runs, and the repository holds none today. It raises a class, so
  it needs no answer.
- Before a merge the session reads the description's verdict report
  against the job's log: `make pr-check` passes with no report and cannot
  tell who made one.
- A path list git could not make leaves the commit high and the check not
  a pass (exit 3, as for the other things the script cannot read).
- A round is judged though main has moved since its head: `make pr-check`
  must fail nothing about the report, the next push rebases, and the merge
  still needs the latest main.
- A low-risk push that closes a finding by a task it adds to `TODO.md`
  gets no round, as one that fixes it (AGENTS.md, "Review findings");
  anything else in the push gets a round.
- This pull request's description carries no verdict report: the commit
  changes no path `scripts/verdict-inputs.sh` lists.
- A pull request of no task has no scope: it is low unless it changes a
  path of the floor, `tests/decision-claims.json` or a decision index
  listed before the commit or by it; where no index is listed it is high.
- The fixes of a later round of a low-risk pull request go without a
  round, as those of its first do.
- A round starts at the push, beside CI. Its reviewer runs no suite and,
  before it reports, reads the head's check runs and CI's verdict report,
  waiting for them if they have not finished; a red check or a moved
  verdict the description does not explain is a finding. No round is
  judged and nothing merges before the head's checks have finished, the
  fuzz job aside. A
  round that waited for CI first would cost one whole run of CI each (the
  longest job of run 51263693426 on main took 12.6 minutes); a red check
  found after the round started costs one push, which the round's own
  fixes usually need anyway.
- The verdict report is taken out of the description before a push that
  changes its inputs and pasted again from CI's log when the head's checks
  have finished, then `make pr-check` runs again: it fails a report of
  other inputs, before a push as after. Round 1 keeps AGENTS.md's rule:
  the report is in the description before review starts.
- After a merge without a rebase the session reads main's checks of the
  merge commit and fixes what this change turned red, at once, in a pull
  request of a new task. A macOS job cancelled for want of a runner
  (BUILD-T040) and a run a newer commit replaced are no such failure.
- `make pr-check` fails a low-risk head that git does not merge with
  main, and a branch that shares no commit with main: the owner's "when
  git reports no conflict", made a check.
- The job is a workflow of its own, on pull requests alone, so a commit on
  main shows no skipped run of it. It runs for every pull request and
  fails only when the report cannot be made, never for a move it lists.
- DOC-T021 is finished here: step 6 of the review-loop skill names no
  re-run and points to the checks before a push.
- `docs/tasks/doc-t034.md` keeps its copy of AGENTS.md as it is: its "Order
  of work" takes later changes first.
