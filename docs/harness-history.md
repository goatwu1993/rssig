# The harness's history

For a session that coordinates, releases or changes the harness with no
memory of how it got here. The harness is AGENTS.md, the project skills, the
checking scripts and what they have a session do
([glossary](glossary.md)). [harness.md](harness.md) says what each part is
for today. This page says what each version changed and why, what was
measured, and what was offered and not taken.

## Picking it up

1. Read [harness.md](harness.md), then this page.
2. Run `make status` and list the open pull requests
   ([commands](../.claude/skills/pr-maintenance/commands.md)). They show what
   is in flight; this page does not.
3. Read [Answered, not yet on main](#answered-not-yet-on-main). It holds what
   was known when version 8 was written (2026-12-23) and is no live list; for
   a later answer, `grep -n 'Owner decision (' TODO.md`.
4. Before proposing a change, read [Offered and not
   taken](#offered-and-not-taken) and the last version below. The list is there
   so that an option comes back with new evidence, not by accident.
5. AGENTS.md, "Ask the owner first", says which changes are asked first.

## Where a figure comes from

| Figure | Source |
|---|---|
| review rounds, and what each found | the "Review ledger" of the pull request's description |
| time from claim to merge | when GitHub says the pull request was created and merged, where it was opened as the claim |
| tasks done and open | `make status` |

## Versions

Versions 1 to 7 were numbered afterwards, by DOC-T043. Each groups the changes
it names, and not every edit of AGENTS.md or a skill.

### 1: a task list and a verdict report (2026-12-02)

AGENTS.md with a flow for the time before 1.0 and three skills already existed.

- `make verdict-report` lists each case whose verdict a change moves. A pull
  request that may change acceptance carries it, and the review keeps a ledger
  (TEST-T031, PR #149). Why: a change that claimed to only reject more let a
  rejected file verify, and six rounds read it as sound.
- Open tasks are in `TODO.md`, changes users can see in `CHANGELOG.md`
  (PR #151).
- Already in force: the owner had reserved CI changes for themselves
  (2026-12-01, [release](release.md#proposed-ci-jobs)).

### 2: procedure in skills (2026-12-09 to 2026-12-10)

- "Nothing ends as a note": what is noticed ends as a fix, a task, or invalid
  with the test that guards it (PR #220). An audit of session reports had found
  twelve items left as notes.
- AGENTS.md went from 313 to 257 lines; procedure moved to the skills and
  documents that use it (PR #224).
- The reviewer's model follows what the pull request touches (PR #245). Why: in
  two sessions the Opus rounds were 65% and 72% of the cost.

### 3: every round reads the commit whole (2026-12-15 to 2026-12-16)

- A round reviews the pull request's one commit whole, never a fix alone (PR
  #286; owner, 2026-12-15: "never review the fix alone"). Why: the head that
  PR #283 merged had never been reviewed.
- Ten rounds at most, then at most two more for a push that changes the commit
  (DOC-T024, PR #300).

### 4: the review retrospective (2026-12-22)

Measured over 75 pull requests merged before it, from their ledgers (DOC-T026):

- 556 rounds, a mean of 7.4 a pull request.
- 2,109 findings: 5.2% defects in product code, 41.2% wrong facts in
  documents, entries, tasks and comments, 9.0% in commit messages and
  descriptions.
- 238 rounds followed a round with no finding in code or tests.
- At least 220 findings were caused by an earlier fix.
- Against a lower cap on the rounds: 45 defects in product code were found in
  round 4 or later, and only 5 of them were made by a fix.

PR #339 told the reviewer what is not under review, had a wording fix add no
unchecked claim, had the merge report say what the review cost, added
"Measured figures" to [testing](testing.md#measured-figures) and had questions
to the owner asked through a selection prompt. The owner on "Measured figures":
"should not you update the generic harness instead of writing how limit work in
agents md" and "a subagent should decide whether the number is acceptable".

### 5: a task scope, and a session with no memory (2026-12-22 to 2026-12-23)

The owner asked (2026-12-22): "you should develop the harness that if i start a
whole brand new session for 0.5.0 without memory, everything should still work
smoothly".

- A milestone's tasks are lines in a file, and `make status` computes where it
  stands (BUILD-T036, PR #343).
- A written scope for each task and the `take-task` and `coordinate-release`
  skills (DOC-T027, PR #344). The owner's answers, but the one on
  PR #296 (the milestone files):
  - "Write less, check by machine" (its check of an entry's form came in
    version 19);
  - "Every push, as today" (version 7 changed this for a low-risk pull
    request);
  - "Short always-on list (Recommended)" (AGENTS.md has its "Start here"; the
    rest is open: DOC-T034);
  - "Draft PR at once (Recommended)" and "By effect (Recommended)".
- The plan's order is "Waits for" clauses in the entries (DOC-T029, PR #347).
- The names that documents and tasks give are checked against the tree
  (TEST-T052, PR #348). The classes that recurred in the 75 pull requests: a
  stale name in prose (32), a "Decided by" without its pull request (12), a stale
  test in "Unit tests" (10), rewritten escapes in the manifest (6), a cited line of
  rssig's own source (3), an unnamed predicted difference (2).
- `make pr-check` checks a commit and its description before each push
  (BUILD-T033, PR #349).

Seven pull requests opened after PR #344 merged, measured on 2026-12-23
(#347, #353, #358, #359, #354, #349, #348; not every pull request of those
hours):

| Kind of change | Tasks | Rounds | Claim to merge |
|---|---|---|---|
| documents | 2 | 3 and 4 | 51 and 66 minutes |
| test code and comments | 3 | 1, 2 and 5 | 47 minutes to 3 hours 38 minutes |
| a checking script or repository test | 2 | 9 and 10 | 3 hours 53 minutes and 4 hours 28 minutes |

None changed what product code does. The mean was 4.9 rounds against 7.4
before, on a different mix of changes.

### 6: skill upkeep is the agent's (2026-12-23)

- A change to a skill that only adds a check or a command or words a rule more
  clearly and changes neither who decides, the review rounds nor what merges
  needs no question. A question to the owner is checked by a second agent, and
  a task asks what it has in one prompt (DOC-T038, PR #352).
- Why: three prompts from two sessions within ten minutes. The owner typed
  "updatw the harness so future afent wont prompt me again?" and chose "Skill
  upkeep is the agent's (Recommended)".

### 7: risk decides the review, CI runs the heavy checks (2026-12-23)

- A pull request's risk class decides its review rounds and whether it is
  rebased before it merges. CI makes the verdict report, and a session runs
  only the quick checks before a push (DOC-T040, PR #367).
- Owner: "Risk decides both (Recommended)", "CI runs the heavy checks
  (Recommended)", and typed "why still runni g locl check. remote check at ci
  is enough" and "tell worker sessions to skip local check too".
- The costs the owner accepted are in
  docs/harness.md, since replaced by [version 18](#18-short-lists-forms-with-limits-and-a-session-merges-on-its-own-judgement-2026-12-24).
- Its own six rounds found 10, 3, 6, 2, 3 and 0 real points in the commit.

Measured the same day on two pull requests of documents, most of whose rounds
ran before PR #367 merged:

| Pull request | What | Rounds | Real points, by round |
|---|---|---|---|
| #373 | the redesign's tasks, a new document of 979 lines among four files | 9 | 8, 11, 8, 2, 4, 1, 0, 1, 0 |
| #375 | the owner's answers, in 35 files | 10 | 2, 5, 2, 4, 2, 6, 3, 1, 4, 0 |

Both are merged, #375 as `015d32c`.

In rounds 4 to 6 of #375, 10 of the 12 real points were a text that a task must
change and that its task document did not name.

Gaps found the same day, each a task: two sessions can share a build directory
and read a stale result (BUILD-T053); nothing checks, in the merge itself, that
a high-risk pull request is on the latest main (DOC-T045).

### 8: a version number and this page (2026-12-23)

- [harness.md](harness.md) gives the version and says when it rises; a
  repository test compares it with this page (DOC-T043, PR #383).
- Owner: "also for version the harness, so future new main/ochestator/release
  session know the history and evolution of the harness in order to pickup and
  update ( just as you do".
- No skill names the rule yet (DOC-T046).

CI answers of that day that reached `main` before this rule did have no
version. They are written here, as what `main` held when the rule began.

- The macOS tests run daily and when started by hand, not on each push to
  `main` (BUILD-T040, PR #377, `3af6c6b`; owner: "Daily macOS run
  (Recommended)"). Why: GitHub cancelled the job when no macOS runner took it,
  and each such push showed as a failed run. A release session now starts the
  `Rust verification` workflow by hand on the release commit and sees
  `Verify (macos-latest)` pass before the tag
  ([release checklist](release.md#release-checklist)).
  `tests/repository/ci.rs` pins what starts the workflow and where its jobs
  run. Opened BUILD-T044.
- `main` is fuzzed every six hours, not on each push, and no run there is
  cancelled while it runs (BUILD-T043, PR #378, `ac2bfdd`;
  owner: "Every 6 hours (Recommended)", in place of "One nightly run"). Why:
  each push cancelled the run before it, which then saved none of the inputs it
  had found. No rule asks anything new of a session. A merge starts no fuzz run
  any more, and nothing in the repository reported a failed scheduled one until
  version 22. `tests/repository/fuzz_workflow.rs` pins the workflow. Opened
  BUILD-T045 to BUILD-T047.
- No pull request starts a fuzz run (BUILD-T048, PR #388, `6bd8a66`; owner,
  typed: "fuzz only on main, not on pr"). Why: each push to a pull request
  started a run, and most were cancelled by the next push. A session starts the
  workflow by hand for no pull request and no push, and never without need
  ([fuzzing](fuzzing.md#continuous-integration)). The one need BUILD-T048 read
  from the owner's words is the new step of the
  [release checklist](release.md#release-checklist): a run by hand on the
  release commit, which passes before the tag. Asked whether to remove the
  words that let a merge or a review round go ahead while a fuzz run is
  unfinished, the owner typed "keep the word. make sure task add fuzz target.
  and also make sure a agent do not run it unnecessary", so AGENTS.md and the
  skills keep them. Opened BUILD-T049 and BUILD-T050.
- CI's feature tests of the library run in two jobs side by side,
  `library-features` and `verification-features`, and `cargo test` compiles the
  dependencies optimised (BUILD-T051, PR #391, `c9f27df`; owner, to a prompt
  headed "CI speed" where several options could be chosen: "Split the slow job
  in two (Recommended)" and "Faster test builds (Recommended)", not "Nothing
  more"). Why: the prompt asked what else should change to make CI faster.
  For a session, a first test build takes longer, and `make lint-decoders`
  takes the setting back with `--config`, so in a build directory that
  `cargo test` also uses it builds the dependencies a second time, once after a
  clean or a lockfile change ([testing](testing.md#decoders-and-encoders-of-names)). No rule
  asks anything new of it.
  From a push to the end of its last job, three finished runs before took 669 to
  1,327 s and six after 559 to 919 s, the last two of them without a fuzz run
  beside them (PR #388). The prompt's estimate for quiet hours, "about 6" minutes
  with both, was not met: the run that waited least for runners took 9.3.
  Opened BUILD-T052, an owner decision.

### 9: a list-only rebase gets no round (2026-12-24)

- A low-risk pull request's rebase for a conflict gets no review round when,
  once a renumbered new task has its new number, nothing but the changelog,
  the task-number table, the release's task list and that task's own entry
  beside main's was in conflict (DOC-T042, PR #382). A high-risk one keeps
  every rule it had.
- What a session does differently: it pushes such a rebase alone, a round's
  fixes after it. Before that push it gives `make pr-check` the head before the
  rebase and the tasks renumbered, reads the lists the check prints, and judges;
  the ledger says what it put together by hand. A reason the check gives always
  means a round, and no reason is never enough by itself
  (replaced by [version 18](#18-short-lists-forms-with-limits-and-a-session-merges-on-its-own-judgement-2026-12-24)).
- Owner, 2026-12-23: "Skip list-only conflicts (Recommended)", to the prompt
  "Rebase round". Why: in 75 past pull requests of all risks, 12 rounds ran only
  because of a rebase, and 11 of them found no defect.
- Opened DOC-T049, which holds what the check does not see and asks whether
  AGENTS.md itself says that the check can add a round.

### 10: most CI changes need no answer first (2026-12-24)

- A change to `.github/workflows/`, or to a toolchain file CI would
  read, is asked first only when a check runs less often or checks less, or a
  job can do more: a permission more than read, a secret, a new third-party
  action, an action used off its pinned commit, a `pull_request_target` trigger
  or a self-hosted runner (DOC-T030, PR #404). Before, every change to the workflows was.
- What a session does differently: it makes any other such change itself and
  tells the owner at the merge. The pull request stays high risk. BUILD-T011,
  BUILD-T019, BUILD-T052 and BUILD-T055 no longer wait for the owner.
- Owner, 2026-12-23: "Only when checks weaken (Recommended)"; 2026-12-24, on the
  trigger, the runner and the pin: "Keep all three asked (Recommended)". The
  costs shown: "loosens your 2026-12-01 rule; added run time is not asked", and "a
  routine update of an action's pinned commit waits for you".

### 11: named renaming tasks run up to three at once, and a follow-up is `required` only for a reason (2026-12-24)

- 0.4.0's numbering tasks that its release task's document lists may run
  together, at most three at once (PR #412). Before, no two tasks that rename
  cases could. The `coordinate-release` skill, section 3, has the rule, and
  build-t027.md listed the 13 tasks and their order
  (replaced by [version 18](#18-short-lists-forms-with-limits-and-a-session-merges-on-its-own-judgement-2026-12-24)).
- Owner, 2026-12-24, to the prompt "Numbering": "Yes, up to three
  (Recommended)". Why: these tasks and eight later ones were 0.4.0's longest
  chain, 21 tasks; it is 13 now. The option's text gave 11, "if the 8 later
  tasks also run beside these (not tried)".
- To watch: the extra review rounds that a rebase over another of the 13 costs.
  The estimate shown with the question was "7 or more"; count them in the
  "Review ledger" of the 13 pull requests.
- A new follow-up is `required` only for a reason the `take-task` skill,
  section 6, lists, and else `if-ready`; before, it was `required` unless the
  description said why not. Owner, 2026-12-24: typed "i need the follow up
  tracked, but not necesaary in 0.4.0", then, asked which ones block 0.4.0,
  chose "Real risk blocks (Recommended)". Measured that day at `a1ec315`, over
  the 34 hours since the milestone file was made: open required tasks went from
  87 to 84, with 38 finished and 35 added, leaving out 5 that entered the list
  already finished.

A CI change since, which raises no version:

- A fuzz run in which a target fails still shrinks and saves the corpus, without
  the inputs that failed and any other that crashes or hangs in the shrink
  (BUILD-T047, PR #406; owner, 2026-12-24: "Shrink and save (Recommended)").
  Why: the save was skipped, and in December 9 failed runs on `main` saved
  nothing. A green run after a red one does not show that the finding is fixed
  ([fuzzing](fuzzing.md#continuous-integration)).

### 12: facts, not task records (2026-12-24)

- The pull request that finishes a task deletes the task's document, after
  moving any fact only it holds to where its rule lives and any open gap to a
  task (PR #411). Before, the document stayed as a record; this page stays, as the one
  deliberate record.
- What a session does differently: once the document is deleted, the description
  holds the scope and says where each fact went, and the message gives the risk
  class ([testing](testing.md#checks-before-a-push)). A finding that something
  "is not stated" ends as a case or a test, not as a sentence in an entry.
- Owner, 2026-12-24: "yup maybe some docs can be removed if there are test cases
  protecting?"; "ok keep track of facts, not tasks. given a test already cover
  what the task done and have a fact? is that what you are suggesting?"; "ok do
  it, keep facts not tasks"; "not onlu tasks, can shrink all prose, keep only
  the facts and  essentials".
- Owner, to the prompt "Task files": "Delete at once". The costs shown: tests no longer
  check the finished scope, an edit of the description can lower the risk level,
  and a file made and deleted in one pull request never reaches git history; the
  first two are repaired in part. To the prompt "Not stated": "Yes, add it
  (Recommended)", with an exception for what rssig newly accepts and no test
  shows.
- Why, measured at `751f223f`: 69 records held 104,340 of the 476,309 words of
  Markdown. Task documents were 64% of the lines added in the last 100 commits
  that changed Markdown. PATH-013, an entry of 2,493 words, makes 109 claims; a
  case shows 41, and nothing shows 13.
- What to watch: whether a session starting cold misses a deleted record. Of
  five compared with their pull request, commit, entries and tests, three lost
  next to nothing, TEST-T052's lost its table of repeated review findings and
  PATH-T026's its evaluation of certval.
- Opened DOC-T052 to DOC-T055, which cut what exists.

### 13: the changelog merges by union, and a script renames a task (2026-12-24)

- A rebase keeps the entries both sides added to `CHANGELOG.md` and reports no
  conflict there (BUILD-T034, PR #416). Before, a session put them together by
  hand. A repository test and `make pr-check` read for what such a merge can
  leave wrong.
- What a session does differently: when main took the number of its new task, it
  runs `scripts/rename-task.sh` before the rebase, where it renamed the task by
  hand in the middle of one
  ([testing](testing.md#a-task-whose-number-main-took)).
- No owner was asked: the skill gains a command, which is skill upkeep
  ([glossary](glossary.md)) since version 6.
- Not merged by union: `TODO.md`'s "Next task
  numbers", whose conflict is what shows two tasks that took one number, and
  this page, where two versions would keep one number. A milestone file merges
  so already.

A CI change since, which raises no version:

- `make lint`'s passes run in two CI jobs side by side, `lint` and `lint-sets`,
  and CI's jobs start from the dependencies a run on main compiled for the same
  inputs (BUILD-T052, PR #403; owner, 2026-12-24, to the prompt "CI speed":
  "Split Lint, add cache", not the recommended "Split Lint"). [How it works and
  what was measured](testing.md#the-build-cache). No rule asks anything new of a
  session: `make lint` runs what it ran. A pull request has two lint checks, "Lint"
  and "Lint feature sets and documentation", and a script that comes to decide what
  a CI job compiles joins the cache's inputs. Opened BUILD-T057, which measures what
  the cache saves.

### 14: a high-risk pull request merges on its turn, a label (2026-12-24)

- A high-risk pull request whose review has stopped rebases for its merge and
  merges only while it has the label `merge-turn`, one at a time (DOC-T047, PR
  #418). Before, turns were messages and no skill named them.
- What a session does differently: it tells the session that started it and
  waits for the label, or takes it itself as the `pr-maintenance` skill,
  "Merge", says; `make status` prints whose turn it is.
- Owner, 2026-12-23, to the prompt "Merge order", "When may one merge without
  that rebase?": "Never: keep one at a time". The option read: "The rule stays.
  The coordinating session hands out turns to one high-risk PR at a time, as it
  began today." Its con: the others wait out each turn, asked for at 35 to 60
  minutes, so about 1 to 2 high-risk merges an hour. It also said "Changes the
  coordinating skill only"; the wait is in `pr-maintenance` too, where a session
  looks before it merges.
- AGENTS.md said that a pull request merges once that skill's
  "Merge" conditions hold too. Owner, asked on 2026-12-24 whether it should:
  "Point to the skill (Recommended)". Not chosen: to name the turn there, or to
  change nothing.
- Owner, 2026-12-24: "just make sure the harness/docs/dev workflow is the
  priority". The coordinating session gives the label to the workflow one first.
- A low-risk pull request waits for no turn, as before. The owner, asked,
  [chose no option](#offered-and-not-taken). The coordinating session then
  recommended no wait, with no further answer, and the owner may still say
  otherwise. Its reasons: a turn given only to a ready pull request lasts
  minutes; 11 of the 79 merges since 2026-12-22T10:00Z changed only the lists or
  a task document; and on 2026-12-24 the high-risk ones were still in review, so
  a wait would have saved them nothing. The first reason went when the turn came
  to cover the rebase, CI and a round, in the same pull request.

How it went before the rule, as the coordinating session reports it:

- Turns began on 2026-12-23 with PR #378, after a one-off hold for #371. A turn
  opened before the rebase and was sized for CI and a round, 45 to 60 minutes;
  PR #374's took 24 (reported). A holder not ready was skipped for the next
  ready one: #381 went ahead of #379, #385 of #388 and #383, #389 of #383; the
  coordinating session put #391 ahead of #383 too. The next in the announced
  order was to go after five minutes of silence.
- Low-risk merges moved main under others: #387 when #388 was one CI job from
  green, which cost it a rebase, CI and a review step; #413, the coordinating
  session's own, before #411 and #412, which each rebased.
- On 2026-12-24 PR #416 merged at 09:51:50Z, forty seconds before the merge call
  of #403, which rebased and took a sixth round. Its session had checked main,
  CI and its own pull request, "but not #403 and not whose turn it was. I relied
  on your earlier message, "the high-risk turn is free", which was several rounds
  old by then." Nothing in the merge steps named turns.

A change since, which raises no version:

- The 72 records of tasks finished before version 12 are deleted (DOC-T052). What
  only a record held and a live text rests on moved to where its rule lives; the
  records are in git history, in `docs/tasks/` at commit `019386d`.

### 15: one changelog line for each pull request (2026-12-24)

- `CHANGELOG.md` has one line for each merged pull request, under Features,
  Fixes or Others, where it had long entries for changes users can see
  (DOC-T057, PR #421). The owner's words are below; the older releases were
  converted from the commits' titles.
- What a session does differently: every pull request adds its line, one with
  no task included, in the first push after it is opened. `make pr-check` then
  fails without it, and a repository test refuses any other form. What a user
  must know goes in a migration note.
- Owner, 2026-12-24: "for the changelog. only allow conventional changelog
  style, with #pr nimber at the end", then "feature:", "fix:" and "others: ( non
  fix and feat come here)", and "can check release please". To "Who writes the
  lines?": "Each pull request writes a line". Not chosen: "A script, from titles
  (Recommended)", "The release-please action". To "What happens to the old
  text?": "Convert every release". Not chosen: "Replace Unreleased only
  (Recommended)", "Keep the old, new from now".
- The owner saw the new words of AGENTS.md and the skills before they merged and
  chose "Use this wording (Recommended)" (2026-12-24). Not chosen: "Skip PRs
  with no scope", by which a `docs: ...` pull request would add no line.

### 16: a changed check is broken before review (2026-12-24)

- `make break-conditions` takes out the conditions and match arms of the
  functions a branch adds or changes in a repository check, one at a time, and
  lists those no test fails without (BUILD-T054, PR #407).
- What a session does differently: it makes the run before round 1 of a pull
  request that adds or changes such a check, and gives a unit test a row for
  each change listed that could alter an outcome
  ([testing](testing.md#breaking-each-condition-of-a-check)).
- Decided without asking, as a skill's line that only adds a check. Why: rounds
  2 to 8 of PR #394 each found such a gap by hand. Run on the heads those rounds
  reviewed, it lists each condition, arm, guard and fixed value they found that
  no test held. It does not list what they found of other kinds: an argument, a
  text, a sum, a loosened comparison, a pattern that asks for more.
- Opened TEST-T063, to read what the run lists for two of the checks already on
  main; the pull request that finishes it opens a task for the others.

### 17: `make quick` says when the toolchain is older than CI's (2026-12-24)

- `make quick` ends with a note when Cargo, or the Clippy it runs, is older
  than the newest stable, which CI installs for every job but the fuzz job, or when it cannot tell (BUILD-T060, PR #431;
  [how it compares](testing.md#development-cycle)). Why: a container held 1.97,
  whose Clippy passed `chunks_exact` calls that CI's 1.100 failed (CLI-T021).
- What a session does differently: it sees the note after Clippy and updates
  its stable toolchain before it relies on that pass.
- Decided without asking: the note rather than running a newer Clippy, and the
  newest stable rather than the version read from CI's log, which needs `gh`
  and three calls. Pinning CI's toolchain was not taken up; it is asked first.

### 18: short lists, forms with limits, and a session merges on its own judgement (2026-12-24)

DOC-T034, with DOC-T055, BUILD-T061 and BUILD-T062.

| What changed | Owner, 2026-12-24 |
|---|---|
| AGENTS.md, the skills and [harness.md](harness.md) are lists and tables | typed "agent md it self also should not be a prose"; "Yes, build it (Recommended)" |
| no risk class, no fixed number of reviews, no merge turn | typed "no more risk. agent decide itself if merable." |
| the review also stops after two reviews in a row with document nits alone | typed "review loop also stops when teo rounds find only document nits . code nits is not included" |
| two tasks may change the same file | typed "this is bad. tests should be enough. two tasks same file is allowed and this rule should be removed" |
| any session takes a LIMIT task | typed "this also shouldbe removed" |
| the latest main is not needed | "Newest-main rule loosened" |
| a rebase gets no review | "Self-check only" |
| a description and a task's document are forms | typed "and facts, pr description should use forms/schema/fields ( less freedom)" |
| word limits | typed "pr desription word count, task word count" |
| a test before a fact row before prose | typed "and facts/test cases over proses" |
| the cold-start audit runs only before a milestone starts | chose "Memory test each change", of the steps to remove |
| no verdict report in the description: `scripts/ci-state.sh verdicts` compares `verdict_moves` with CI's | chose "No pasted verdict report" |
| no list of checks in the description | chose "No list of checks" |
| the release writes the changelog | typed "lets hand written when release" |

Why: the owner found the rules too long and reviews and merges too slow.

BUILD-T008 then built an answer and raised no version: CI's `msrv` job builds
both packages, their tests and the no_std engine on the MSRV on every pull
request (owner, 2026-12-23, "Build only, every PR (Recommended)", PR #375).

What to watch:

- fewer reviews: a defect found on main that a second review would have seen;
- two pull requests that each pass and clash on main: main goes red, and the
  session that merged repairs it;
- a wrong hand-merge in code that no case reaches. One was found in the 22
  reviews after a rebase that were counted (PR #392, round 12).

### 19: an open entry has one spelling and a line limit (2026-12-25)

TEST-T054, the last part of "Write less, check by machine" (PR #344).

- What a session does differently: it wraps an entry at 120 characters a line,
  and `make quick` fails another spelling of the owner-decision marker or of
  "Waits for".
- Decided without asking: 120, the changelog line's limit, and a list of the
  entries already wider rather than rewrapping them.

### 20: several reviewers at once for a change of many entries (2026-12-25)

DOC-T064. Of five pull requests reviewed on 2026-12-24 and 2026-12-25 that
wrote more than five entries, three had a real defect found by review after
review, each a different one, and two did not. The five are those whose
ledgers were read for the owner's question; #415, #450 and #453 wrote more
than five too and are not counted here:

| Pull request | Entries written | Reviews | Reviews with a real defect |
|---|---|---|---|
| #435, CMS-T022 | 9 trimmed | 9 | 8 |
| #437, RDP-T002 | 10, and CMS-021 | 8, not yet merged | 6 |
| #441, APPX-T001 | 14, and 2 renumbered | 5 | 4 |
| #448, NAVX-T001 | 6 | 3 | 1 |
| #449, PS-T001 | 9 | 4 | 0 |

The counts are the ledgers' rows (`gh api repos/<owner>/<repo>/pulls/<n> --jq .body`).

- What a session does differently: a review of a change that adds, rewrites
  or trims more than five entries starts one reviewer for each five or part of
  five, at most four, at once (review-loop, "Who reviews").
- Owner, 2026-12-25: "Several reviewers at once (Recommended)".
- Decided without asking: five to a reviewer and four at most; the option said
  "more than about five entries" and named no upper number. A trim counts
  (#435); an entry whose number, place, link or name alone changes does not
  (#447 changed 13 entries, 10 of them by about a word).
- Not measured yet: whether the reviews of such a change fall.

BUILD-T029 then built an answer and raised no version: CI's `verify` job runs
the release program with its standard output closed (owner, 2026-12-23, "Run
the real binary (Recommended)", PR #375).

### 21: gaps a claim, a question count and a scratch copy left (2026-12-25)

DOC-T039, from PR #348 and the audits of PR #352 and PR #367.

- What a session does differently: work the owner gives with no ID is claimed
  by the next number, with no entry; a finished task's commit is named, not only
  refused; a coordinator counts each question open to the owner, and one for a
  session that has not asked yet; a session sends its questions in the
  description before it asks them; the coordinator says what each waiting task asks; a reviewer's scratch
  copy builds in a target directory of its own; a task that adds a missing pin
  adds its case; `ask` has one question an item.
- DOC-T036 and DOC-T037 lost "(owner decision: it changes a skill)": the reason
  is none since [version 6](#6-skill-upkeep-is-the-agents-2026-12-23), and each can
  be finished without asking.
- Decided without asking: questions are counted because the limit's words say
  questions. Counting sessions would allow more, and PR #352, round 8, found
  that to be a change of the limit. `scripts/rename-task.sh` reads the title of
  a task with no entry from the commit's subject. One prompt of four can still
  pass three, as before: DOC-T068 asks the owner.

### 22: `make status` lists the scheduled fuzz runs to handle (2026-12-25)

BUILD-T045. Nothing in the repository showed how a scheduled fuzz run ended, no
pull request is fuzzed (BUILD-T048), and since BUILD-T047 a run can pass after
one that failed while the bug is still there.

- What a session does differently: a session that coordinates has each listed run
  handled, by a session of its own (coordinate-release, "Following the work";
  [fuzzing](fuzzing.md#a-scheduled-run-to-handle)), and a release waits until
  none is listed.
- Decided without asking: a tracked file says a run is handled. A GitHub issue
  would need `issues: write`, and a later green run shows no fix (BUILD-T047).

### 23: the repository checks run on the merge before it is made (2026-12-25)

BUILD-T070. #443 added a check and #449 a text that fails it; each passed
alone, and main went red (repaired in #459).

- What a session does differently: `scripts/merge-check.sh` runs just before
  the squash (pr-maintenance, "Merge"). A rebase is still not needed because
  main has moved, only when this fails or GitHub reports a conflict.
- Decided without asking: a script and not a CI job, since a run sees the main
  of its own start; three suites of checks, not the run of every case, which
  took longer than all the rest.

### 24: every session on Opus at low effort; a reviewer reports to its session (2026-12-25)

DOC-T067. Two changes, each one row or item of a skill.

- What a coordinating session does differently: it starts every session on
  Opus at low effort, whatever the task (coordinate-release, "Starting
  sessions"). Before, product code and an entry that pins acceptance took Opus
  and all else Sonnet, at high effort.
- Owner, 2026-12-25: "let try some opus low", then "yup just make it in
  portfolio and observe", then "from now on all session use opus low."
- Decided without asking: a reviewer keeps the model and effort of review-loop,
  "Who reviews"; the owner's words name sessions. A session at work keeps the
  model it started with.
  The reviewer's line was not asked first: it changes neither who decides, who
  reviews, what is reviewed, when a review stops, nor what merges.
- Not measured yet: whether a task on product code needs more reviews at low
  effort. One task, of a repository test and no product code, had merged at
  low effort when the owner decided (TEST-T051, PR #467: two reviews, one with
  a real defect).
- Not checked: where the tool that starts a reviewer takes no effort, the
  reviewer may run at its session's, which was high and is now low (DOC-T037
  holds what a skill says there).
- What a session does differently: it tells each reviewer to give its report
  as its final answer and to message no session (review-loop, "Each review").
  Five reviewers' reports reached the coordinating session on 2026-12-25, from
  the sessions of PRs #443, #469 and #473 (that session's record; DOC-T058
  held the same of PRs #406 and #416).

### 25: a new entry point or parser names its fuzz target (2026-12-25)

BUILD-T050. [fuzzing.md](fuzzing.md) asked for the target and nothing checked it.

- What a session does differently: a task that adds a public function that can
  be given untrusted bytes or text gives it a line in `fuzz/entry-points.txt`
  (`every_entry_point_given_untrusted_input_has_a_fuzz_target_or_a_reason`);
  one that adds a parser that is not `pub`, which the test does not see, names
  its target in the form (take-task, "The form, before any code"), and the
  reviewer looks for both (review-loop, "Each review").
- Owner, 2026-12-23 (PR #388): "keep the word. make sure task add fuzz target.
  and also make sure a agent do not run it unnecessary".
- Decided without asking: a list with a reason for what needs no target, not
  the prose of the targets' table; no list of the parsers that are not `pub`,
  as most functions that take bytes there are steps of a listed one.

### 26: every reviewer on Opus, at low effort where no product code or verdict changes (2026-12-29)

DOC-T069. The table of review-loop, "Who reviews".

- What a session does differently: it starts the reviewer of a change that
  cannot move a verdict on Opus at low effort, before on Sonnet at high, and
  that reviewer runs `/code-review low`, before `high`. Product code, a case, a
  fixture and an entry that pins acceptance keep Opus at high effort.
- The table's first row now also names product dependencies and features, and
  anything else that can move a verdict: CI's report shows only what the cases
  run. It leaves out unit tests, which the chosen option gives to low effort.
- Owner, 2026-12-29: typed "use opus low is enough ( implemening as well as
  reviewing" in the session of LIMIT-T027; asked by the coordinating session
  how far that reaches, chose "Low, but high for code (Recommended)" over "Low
  everywhere" and "Only that session for now".
- As the chosen option says, that session keeps the words typed in it: its
  reviewers run at low effort, on product code too (its PRs #492, #493 and
  #445).
- Not measured: what a reviewer at low effort misses. No review at low effort
  had been compared when the owner decided.

### 27: every agent that writes or reviews on Opus at low effort (2026-12-29)

DOC-T070. It replaces the table of version 26.

- What a session does differently: it starts the reviewer of every change on
  Opus at low effort, before at high where the change could move a verdict,
  and that reviewer runs `/code-review low` (review-loop, "Who reviews"). An
  agent it starts for any other part of its task runs so too (take-task, "The
  work"), where no skill said how.
- Owner, 2026-12-29: typed "use opus low ( for implementing and review) from
  now on" in the two sessions at work, then to the coordinating session, which
  had asked whether low effort becomes the rule for every change. It had
  offered "Keep high for code" as the other option.
- Seen that day in three pull requests on product code reviewed at low effort:
  no real defect in #492 (one review) and #493 (two). In #445 the first review
  missed what the second, at low effort too, found: a PE page offset over 4 GiB
  could wrap for a library caller. Its mutation run found three missing assertions,
  for code that was right.
- Not measured: what a reviewer at high effort would have found in them.

### 28: the mutants run beside the review; an entry need not list what it leaves out (2026-12-31)

DOC-T071.

- What a session does differently: it starts `make mutants` together with the
  reviewer, where the run had to end first, and judges both together, so that
  one push holds the fixes of both (review-loop, "Each review"). No review ends while the run
  goes on. A condition inside `ensure!` or `matches!` is still broken by hand
  before the review, since that changes the checkout the reviewer reads.
- A decision entry says what rssig does and need not list everything it leaves
  out; a departure is still stated
  ([Length and shape](decisions.md#length-and-shape)).
- Owner, 2026-12-31: typed "ok for both" to the coordinating session, which had
  named the bad side of each: a missing test the run finds may cost one more
  review, and a gap nobody wrote down is easier to miss.
- Why: the sessions of PATH-T081, before its first review, and of CLI-T002 (PR #543),
  before its second, reported that they waited for the run. Reviews of entries asked for lists of
  what is not judged, and no rule said when such a list is whole; MSI-T001 and
  CLI-T001 fill two indexes.
- Not measured: how much longer the run and the review take on one machine.

### 29: release-please cuts the release (2026-12-31)

BUILD-T076.

- What a session does differently: it writes no version, changelog line or tag.
  A workflow keeps the release's pull request open, and the owner's merge of it is
  the release. The release task's own pull request merges before it
  ([Release checklist](release.md#release-checklist)).
- `make pr-check` fails on any new changelog line, a release's too;
  `ci-state.sh wait` takes a replaced `Release please` run for no failure.
- Owner, 2026-12-31: typed "forget it. let not write changelog", then "create a
  release workflow. use github bot itself to run release please action". This
  replaces "lets hand written when release" (version 18).
- Why: the hand-written section of 0.4.0 (PR #559) took six rounds of review.
- Not measured: a release cut this way.

### 30: what `any` leaves unread is not asked about (2027-01-01)

- What a session does differently: a change that accepts more only because, under
  `--signatures any`, a signature refused, or refused sooner, leaves something unread
  ([POLICY-001](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify),
  "Left unread") is decided without asking, and listed in the pull request.
  Anything else that accepts more is still asked first.
- Owner, 2027-01-01: "yes open the pr for the any rule", to the coordinating
  session's proposal, after "i found may question is due to the sig amy sig all,
  do you have any suggestion".
- Why: on one day three pull requests asked it (#572, #593, #592), the last three
  times, and each answer was to allow it.

### 31: a release under way stops other merges (2027-01-02)

- What a session does differently: from the release task's draft to the tag it
  merges only what pr-maintenance, "Merge", "no release under way", lets through;
  the coordinator does steps 3 to 5 of the release checklist, and the owner
  approves the runs and merges; the owner confirms a milestone's list before its
  pull request merges; a session tells the one that started it that it has
  merged; the coordinator wakes itself each hour; only a milestone whose release
  task is open takes lines.
- Owner, 2027-01-02: "From release task draft (Recommended)", "Before its PR
  merges (Recommended)" and "No, only open ones (Recommended)".
- Why: the cold-start audit before 0.5.0 (2026-12-31) found each of these not
  said, or said in two ways (DOC-T074).

## Answered, not yet on main

The answers and instructions of the owner about the harness that were known
when version 8 was written (2026-12-23) and that no version above holds: what
each asks for is not on main. It is no live list. For a later answer, read the
"Owner decision" lines of the open tasks
(`grep -n 'Owner decision (' TODO.md`); a task may also keep an answer in its
document alone. A row with no date is of 2026-12-23. PR #375 is merged
(`015d32c`). The pull request that builds one removes its row and says what it
changed in its version's section, or in the last one where it raises none.

| Answer | What it settles | Task | Recorded by |
|---|---|---|---|
| typed "say what change but keep task id in title" | a pull request's title says what changed and keeps the task ID | DOC-T033 | PR #375 |
| "One file per task (Recommended)" | each open task in a file of its own; the list and the next number are derived from the files, and the milestone file goes | DOC-T044 | PR #383, [its document](tasks/doc-t044.md) |
| decisions on the development cycle, relayed by a parent session (2026-12-09) | a runner for the checks, with `make check-all`, `make doctor`, a summary and a log for each step; what picks steps from the changed files is read as superseded | BUILD-T022 | PR #233, [its document](tasks/build-t022.md) |
| answers in the Claude conversation (2026-11-27) | how a decision entry's status and "Decided by" are settled, as the starting point of the 1.0 gate | DOC-T012 | PR #101, [its document](tasks/doc-t012.md) |

## Offered and not taken

Not every option of every prompt: the document of a task answered and finished
before version 12 has its own, in git history (`docs/tasks/` at commit `019386d`).
Where no record on `main` held a prompt before this page, its labels come from
the coordinating session's log of 2026-12-23: this page is the only record of
"Description from the scope", "Follow-ups as pointers" and "Decision entries
as files, after 0.4.0", and the merge-order options are recorded here and in
[version 14](#14-a-high-risk-pull-request-merges-on-its-turn-a-label-2026-12-24) alone.

| Offered | When | The owner's answer |
|---|---|---|
| one spec for each session (the owner's own question) | 2026-12-22 | "each task should have a sepc not each session" |
| subagents in place of sessions for tasks | 2026-12-22 | "i think nested session is still better as i can jump in" |
| merging a Sonnet-reviewed pull request's last wording fix with no round; a rebase that moves only context lines as no change; the loop's counts in one place (DOC-T026) | 2026-12-22 | "maybe keep only question 2": none of the three. Version 7 later freed a low-risk pull request's fixes |
| risk deciding the review alone, or no change | 2026-12-23 | "Risk decides both (Recommended)" |
| only the verdict report moving to CI, or no change | 2026-12-23 | "CI runs the heavy checks (Recommended)" |
| "Description from the scope" | 2026-12-23 | not chosen |
| "Follow-ups as pointers" | 2026-12-23 | not chosen |
| "Decision entries as files, after 0.4.0" | 2026-12-23 | not chosen |
| removing from AGENTS.md and two skills the words that let a merge or a review round go ahead while a fuzz run is unfinished, in PR #388 or later on their own | 2026-12-23 | typed "keep the word. make sure task add fuzz target. and also make sure a agent do not run it unnecessary" |
| two renaming tasks at a time, or still one ("Yes, two at a time", "Keep one at a time") | 2026-12-24 | "Yes, up to three (Recommended)" (version 11) |
| what 0.4.0 waits for: "Safety plus the rules (Recommended)", "Safety and redesign only" | 2026-12-24 | "Keep all 86" |
| the class of new follow-ups: "Required only for real risk (Recommended)", "Real risk or workflow", "Keep required by default" | 2026-12-24 | typed "i need the follow up tracked, but not necesaary in 0.4.0" |
| which new follow-ups block 0.4.0: "Only wrong accepts and crashes", "Nothing new blocks" | 2026-12-24 | "Real risk blocks (Recommended)" (version 11) |
| a finished task's file: "Keep only the scope (Recommended)", "Keep files as today"; the review step for "is not stated": "Only for error reports", "No, leave review as is" | 2026-12-24 | "Delete at once"; "Yes, add it (Recommended)" (version 12) |
| a high-risk pull request merging without a rebase when GitHub shows no conflict and main changed none of its files since its last rebase (the changelog, `TODO.md` and the release's task list aside), or whenever there is no conflict; with either, "While main is red only the fix merges" | 2026-12-23 | "Never: keep one at a time" ([version 14](#14-a-high-risk-pull-request-merges-on-its-turn-a-label-2026-12-24)) |
| whether a low-risk pull request must wait while a turn is open: "Yes, wait for the turn (Recommended)", "No, never wait", "Wait only on shared files" | 2026-12-24 | none; typed "what do you think? or maybe no need? since test protect those? the turn is for avoid other merge in and have to rebasing not becase i force so.", "but anyway a low can ignore rebase and ignore merge window." and "but then a high will be difficult to merge?" ([version 14](#14-a-high-risk-pull-request-merges-on-its-turn-a-label-2026-12-24)) |
| what replaces the round after a high-risk pull request's rebase: "Clean free, hand-solved checked (Recommended)", "Lists only, as decided"; the new words of its item 3: "High risk only"; the self-check before it is on main: "Only if no product file", "No, once on main" | 2026-12-24 | "Self-check only"; "Yes, these words (Recommended)"; "Yes, from now (Recommended)" ([version 18](#18-short-lists-forms-with-limits-and-a-session-merges-on-its-own-judgement-2026-12-24)) |
| who writes the changelog: "Own script, at release (Recommended)" (chosen first), "release-please as an Action", "release-please by hand", "Keep typing the line" | 2026-12-24 | typed "lets hand written when release" (version 18) |
| when the review stops, where two pull requests had four and five reviews and one real defect between them (#449, #444): "Two clean in a row (Recommended)", "One clean review", "Keep the rule" | 2026-12-25 | typed "keep observing." |
| how a change of many entries is reviewed: "Session checks first", "Hard limit, then redo", "Keep as is" | 2026-12-25 | "Several reviewers at once (Recommended)" (version 20) |

What the design of version 5 left out is in [harness.md](harness.md#not-taken).

## How the owner works

In their words:

- "you start asking me to type again. you should research , list pros cons (
  citation if normal tasks) and prompt me to select ( wht is the feature call"
  (2026-12-22). The `owner-question` skill is the form.
- "i think agent md should only kept very meta wordings( like code start
  readyness, tdd, must read xxx when xxx, skills) etc?" (2026-12-22).
- "maybe you should update skills and agents md instead sending them message"
  (2026-12-22). A rule goes where the next session reads it.
- "collect all followup, never drop" and "you should decide if task should be
  in 0.4.0" ([coordinate-release](../.claude/skills/coordinate-release/SKILL.md),
  "Following the work").

## What changing the harness has shown

- A fix in a harness change can move a rule that is asked first: in PR #352 a
  round's fix changed a limit in a skill, and round 8 found it.
- A reviewer not given a quotation of the owner reports that it cannot find it:
  PR #339, round 6, two true quotations.
- Breaking each rule of a checking script in turn finds rules no test guards:
  PR #349, round 8. BUILD-T039 tracks doing it before review, for
  `scripts/pr-check.sh` alone.
