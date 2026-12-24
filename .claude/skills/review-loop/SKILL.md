---
name: review-loop
description: >-
  Run /code-review on the current PR or diff in rounds, fix every valid
  finding, track valid findings that don't belong in this PR, and stop when a
  round brings no new valid finding in code or tests, or after a low-risk
  PR's one round. Use on your own, without
  being asked, once a PR is marked ready for review and before it merges (a
  draft is not reviewed); also when asked to review a PR or diff.
---

Review and fix in rounds, in this same turn, with no timer or wakeup. Start
it yourself: a PR is not ready to merge until a run has finished
(pr-maintenance, "Merge"). The rounds below, ten and at most two extra for
a high-risk PR and one for a low-risk PR, or more where "Stop" gives it
another, count per PR, not per run: starting it again does not reset them.

Why it works this way (the review loops of ten merged PRs, read on
2026-12-02, TEST-T031): of 44 real defects found in round 4 or later, 20 were
introduced by an earlier round's fix, 14 were in the first push and missed, 9
were findings already judged and raised again, and most were labelled nit
by the reviewer. The worst miss changed what rssig accepts and was read as
sound for six rounds.

On 2026-12-15 PR #283's round 3 was given only the previous round's fixes,
and the head that PR merged (a rebase onto a moved main that renamed its
follow-up tasks, pushed after its last round) was never reviewed. The owner
then ruled, in the Claude conversation: every round reviews the PR's one
commit whole, and a fix is never reviewed alone. A fix is judged as part of
the whole change, where its defects show.

## Who reviews

Each round's reviewer is a subagent that has not written the change (the
Agent tool, `model` as below, `effort: high`): it runs /code-review on the
pull request and then reads the whole diff, the commit message and the
description itself. It is given what "Each round" step 1 lists, not your
own conclusions, and its strength is chosen by what the change does
(owner, 2026-12-22: "By effect"):

- **Opus, high effort** when anything other than a comment or document
  changes under `engine/src` or `src`, when a case, fixture or
  acceptance-pinning decision entry changes, or when the verdict report
  lists a move.
- **Sonnet, high effort** otherwise.

The task scope's `review` says which before the work starts; a change that
turns out to do more is reviewed by Opus, and the scope is corrected. Why
two strengths (owner, 2026-12-10, in the Claude conversation): in two
sessions of that day the Opus review rounds were 65% and 72% of the
session's cost, while the defects that mattered (a changed Decided
acceptance, a memory amplification, an issuer-matching break, a
revoked-to-good path) were all in PRs of the first kind.

## Before round 1

1. **Measure acceptance.** If the PR may change what rssig accepts or
   rejects, its description holds the verdict report CI made for the head
   before round 1 (AGENTS.md, "Pre-1.0 flow"); pr-maintenance, "Title and
   description", gives the order of the push, the paste and `make pr-check`
   for every later push. Any REJECT-TO-ACCEPT line is either the owner's
   recorded answer or a defect to fix before review.
2. **Start the ledger:** a list in the PR description, under "Review
   ledger", one line a round (pr-maintenance, "Title and description"): the
   head commit it reviewed whole, the reviewer, and each finding in a few
   words with its judgement (fixed, tracked as which task, dropped and why,
   or invalid and why).
3. **Have the task scope.** The task text the reviewer is given ("Each
   round" step 1) is the task scope: in `docs/tasks/<id>.md` as the PR's head
   has it or, once the commit deletes that, in the description. Tell the
   reviewer to try `must_not_change` first. A finding in
   a line this PR adds or changes is inside, whatever `changes` lists. A
   valid finding in text the PR did not touch, outside `changes` and
   `done_when`, a wrong sentence included, is "not in this PR's scope" for
   step 4, and one task may hold several; one that shows the scope itself
   is wrong (a site it misses, a line already done) is fixed in the scope.
   What every PR carries is always inside:
   `TODO.md`, `CHANGELOG.md`, the milestone file, the task document's
   deletion and the commit message.

## Each round

1. The reviewer ("Who reviews") reviews the PR. Every round, the last included, reviews the
   whole PR: its one commit, amended and rebased as pr-maintenance says,
   against main,
   `git diff origin/main...HEAD` after a fetch, and its message, `git log -1
   --format=%B`, whose body is the squash-merge body (pr-maintenance). Never
   review a fix alone: not the patch between two pushes, not a diff from an
   earlier head, not a list of what changed since the last round. A round
   given less than the whole commit is not a round.
   A round starts at the push, beside CI, except as pr-maintenance's
   "Title and description" says for round 1. Its reviewer runs none of
   `cargo test --locked`, `make lint` and `make verdict-report` (owner,
   2026-12-23); a test it needs to prove a finding is its own to run.
   Before it reports, the reviewer reads the check runs of the head and,
   for a PR that may change what rssig accepts or rejects, CI's verdict
   report from the job's log (commands.md has both, and "Wait for CI"),
   waiting for those to finish if they have not, the fuzz job aside. A red
   check, or a moved verdict the description does not explain, is a
   finding.
   Tell the reviewer to confirm the PR's risk class first (docs/glossary.md,
   "risk class"): the scope's `risk` or, with no task, what `make pr-check`
   prints. A PR called low that changes anything that row calls high is
   high, its scope is corrected and "Stop" treats it so.
   Give the reviewer the whole-PR diff command, the commit message, the
   task text (with no task, the owner's request) and the PR description as
   written (including the owner's answers, what was decided without asking,
   the ledger and, once pasted, the verdict report). Tell it what is not
   under review
   (DOC-T026):
   - The description's prose and its ledger are context for the round, not
     its subject. What AGENTS.md or docs/testing.md "Measured figures"
     requires in the description stays under review, among it the verdict
     report, the owner's answers, what was decided without asking, the
     judgement of the figures, the task scope and whether each place under
     "Moved from the task's document" holds its fact. The commit message
     stays under review.
   - The attribution lines that end a commit message or a description are
     the host's.
   - Line width and wrapping are a finding only where a stated rule is
     broken.
   - A point the ledger already judges is not raised again without new
     evidence; list those points in the round's prompt.
2. Judge every finding yourself against the code and the cited sources. The
   reviewer's severity is a hint, not a judgement. A finding the ledger
   already judges is not re-argued. No round is judged before the checks of
   the head it reviewed have finished, the fuzz job aside, and, where the PR carries a verdict
   report, CI's is pasted and `make pr-check` fails nothing about it
   (pr-maintenance, "Title and description"). That main has moved holds
   up no judging: a high-risk PR rebases before its next push and merges
   only from the latest main, and a low-risk one rebases only for a
   conflict (pr-maintenance, "Branch").
3. Valid and belongs in this PR: fix it at its cause. Where the reviewer
   offers a structural fix and a narrower patch, take the structural one or
   say in the ledger why not. Every fix comes with a test that fails without
   it, unless it only fixes wording (AGENTS.md, "Review findings").
   A finding that a consequence or a diagnostic "is not stated" is closed by
   naming in the ledger the case or test that shows it, or by adding one, not
   by adding a sentence to a decision entry; only something rssig newly
   accepts that no test shows keeps its sentence there, and it still ends as
   a case or a task (AGENTS.md, "Review findings") and is asked first where
   "Pre-1.0 flow" item 1 says so.
   A wording fix removes the false clause or replaces it with what the
   code, a measurement or the cited source shows. A fix that has to state
   something new, a new predicted difference included, has that statement
   checked against the code or the source by a fresh subagent before the
   push; the text of a task tracked under step 4 is not checked so. The
   check is no review and no round: every round still reviews the commit
   whole (DOC-T026: of the findings of 75 PRs, at least 220 were made by an
   earlier round's fix).
4. Valid but not in this PR's scope: track it as a task (`TODO.md`, with
   detail in `docs/tasks/<id>.md` when it needs more than a few lines). A
   finding answered "document it or fix it" ends as a fix or a task, never
   as a note alone. Only a real defect or a real coverage gap becomes a
   task; a style point is fixed in this push or dropped with a reason, and
   one in text this PR did not touch is dropped.
   Nothing ends as a note (AGENTS.md, "Review findings"): anything
   noticed while doing the task, not only a review finding (a limit, a gap,
   an unchecked claim, a step that could not run for a reason other than a
   missing toolchain target), ends as a fix in the same PR, a task in
   `TODO.md`, or invalid with the test that guards it. A report or document
   that says "noticed", "known limit" or "not verified" with none of these
   is unfinished.
5. Invalid: say why in one line. If the reason is that the case cannot
   happen, is already covered or is unreachable, name the test that fails when
   that stops being true (AGENTS.md, "Review findings"). With no such test the
   finding is valid but unguarded: fix it (step 3) or track it (step 4). A
   finding that is wrong on the facts, such as one that reviewed the wrong
   diff, needs no test; say what it misread.
6. Add the round to the ledger, run the checks before a push (the
   `take-task` skill, section 5), commit as the PR requires, and push: the
   round's fixes and the fix of a red check it reported go in one push
   (for a low-risk PR the fix of any other red check is another change:
   "Stop"), and a verdict
   report in the description follows the order pr-maintenance's "Title and
   description" gives.

Code and tests come first: findings about wording, comments, citations or
task text are collected and fixed together, unless they make a statement
false (fix those at once).

## Stop

A low-risk PR (docs/glossary.md, "risk class"; owner, 2026-12-23) has one
round, which reviews the commit whole and whose findings are judged, fixed
or tracked as "Each round" says. The push that fixes a round's findings
gets no further round: the checks before a push and CI's checks of the
head stand in for it, and the ledger gets a line for each such push. A
finding closed by a task the push adds to `TODO.md` is fixed for this
(AGENTS.md, "Review findings"). Anything else in that push makes it
another change. Any
other change to the commit gets a round, a rebase for a conflict with main
included unless it is a list-only rebase (below), and that
round's fixes are pushed in the same way. The fix
of a red check the round did not report, one that went red after the fix
push included, is such a change and gets a round. Any change, a fix included, or a finding that makes
the PR high risk moves it to the rules below, the
rounds it has had counted, and it stays there.

A PR's rebase is list-only (docs/glossary.md; owner, 2026-12-23 for a
low-risk PR's rebase for a conflict, 2026-12-24 for any rebase of a
high-risk PR), and its push gets no round, when all three hold:

- the session finds that, once a renumbered new task has its new number,
  nothing but the three lists and that task's own entry beside main's was
  in conflict; for a high-risk PR, nothing else of the commit changed
  either, not even a line of main's within three lines of its own;
- `make pr-check`, given the head before the rebase (pr-maintenance,
  "Branch"), gives no reason for a round;
- the session has read what the check printed below its line, the lists
  from git's own merge to the head, and the ledger line says what it put
  together by hand.

The check is a veto and no verdict. A line `rebase: a review round is due`
about the head that is pushed always means a round. The line `rebase: this
check found no reason for a round` is never enough by itself: what the
check does not see is in docs/testing.md, "The check of a list-only
rebase". The checks of the pushed head are green before the merge, as for
every head (pr-maintenance, "Merge"), and a verdict that its verdict report
moves and the report before the rebase did not means a round.

For a high-risk PR a list-only rebase leaves the loop where it was: its
push asks for no round and is not counted for the extra rounds, a round
that was due before it is still due, and the ledger gets a line for it.
Where the head before it was the `<reviewed-head>` of the test of an
unchanged commit below, or stood for it, the head it pushed now does. That
test comes first: a rebase it finds unchanged needs no check.

Up to "However the loop
stops", the rest of this section is for a high-risk PR; the reports after
it are for every PR.

When a round up to the ninth brings no new valid finding in code or
tests, push the collected wording fixes, if any. If the PR changed after
the head that round reviewed (collected wording fixes, a false statement
fixed at once, or a rebase that changed the commit and is not list-only),
run one more round on the whole PR, as "Each round" step 1 says, and stop
when a round brings no new valid finding (from the tenth round on, the paragraph below decides);
otherwise stop there. A push, a rebase included, leaves the commit
unchanged when all three hold:

- `for b in 1 2; do git diff <head>~ <head> | tr '\000' "\00$b" | git patch-id --verbatim; done`
  prints the same two lines for `<reviewed-head>` and for `HEAD`, and neither
  is empty (a patch ID stops at a NUL byte, so another byte stands for it,
  one in each line, since a file may hold either itself; `--verbatim`, not
  `--stable`, because `--stable` ignores whitespace);
- `git log -1 --format=%B <head>` prints the same message for both heads;
- `git merge-tree --write-tree --merge-base=<reviewed-head>~ HEAD~ <reviewed-head>`
  prints the tree that `git rev-parse HEAD^{tree}` prints (a patch ID does
  not see a hunk moved to an identical block). `--merge-base` needs git 2.40
  or later: an older git prints no tree, and the commit counts as changed.

Any other push but a list-only rebase, such
as a fix or a rebase that resolved a conflict in another file, changed the
commit. This holds
until the merge: such a change after the loop stopped reopens it for one
more round, within the cap below.

From the tenth round's findings on (AGENTS.md, "Pre-1.0 flow"), fix only
a new finding you judge a real defect, a false statement included only if
you judge it one (this overrides "fix those at once" above); track as a
task, as step 4 says, a valid finding you do not fix that is a real defect
or a real coverage gap, and drop the rest, style and wording points and
wording fixes still collected among them, with a reason.
From the tenth round on, the loop stops after each round unless a push that
changes the commit follows it: any push the test above does not find
unchanged, whether a fix, a tracked task or a rebase that is not list-only.
That push reopens it
for one more round on the whole PR, an extra round; one extra round covers
every push since the last round, reviewing the latest head whole. There are
at most two extra rounds in all, rounds 11 and 12. After the twelfth round,
fix only a real defect, track as above, run no further round, and merge the
head. The owner ruled so in the Claude conversation (DOC-T024): the extra
rounds on 2026-12-15, after PR #283's head, a rebase pushed after its last
round, merged unreviewed; one round for several pushes, and only real
defects fixed from the tenth round's findings on, on 2026-12-16. So the head that merges is the head the last round reviewed
whole or, by the test above, the same commit, list-only rebases aside, unless it
was pushed after the twelfth round.

However the loop stops, report what was fixed, what is tracked and where,
and what was judged invalid, why, and which test guards each reason.

Report also what the review cost and why (owner, 2026-12-22; DOC-T026),
from the review ledger and not from memory:

- how many rounds ran;
- what each round found, by kind: a defect in production code; a missing
  or weak test or guard; a wrong or stale fact in a document, a task
  document, the commit message or the description; text a rebase left
  stale; a count, ID or cross-reference that did not match; format;
  wording;
- what made the number of rounds grow;
- which findings a mechanical check could have caught before round 1. A
  class of real defect or coverage gap that a check could catch and no
  task holds becomes a task (AGENTS.md, "Nothing ends as a note"): added
  with the last push of fixes while the loop is open, and once the loop
  has stopped in a PR of its own, opened after this one merges.

The owner reads this in the report of the merge (pr-maintenance, "Merge"),
so no session has to be asked for it afterwards.

## The rules for findings

A finding is valid, or wrong on the facts (it reviewed the wrong diff, or
misread the code). An argument that it "cannot happen" is not a third kind: it
holds today and says nothing about the change that makes it happen.

1. **Guard what makes a finding invalid.** A finding judged invalid because the
   case cannot happen, is already covered or is unreachable names the test that
   fails when that stops being true. With no such test the finding is valid and
   unguarded: add the test in the same change, or track it as a task in
   `TODO.md`.
2. **A test defends the case as well as the code.** A case, fixture or
   validator rule that rests on an assumption (a point the request lists, a
   size cap, a field combination that is rejected) has a test that fails when
   the assumption stops holding, so a stale case fails loudly instead of
   passing for another reason.
3. A finding that is wrong on the facts needs no test; say what it misread.
4. **A fix to code, tests or behavior comes with a test that fails without
   it.** A fix made in review is new code and gets the same proof as the
   change itself. A wording fix needs none.
5. **"Document it or fix it" ends as a fix or a task.** A finding answered
   by a note alone comes back; fix it, or track it in `TODO.md`.
6. **Nothing ends as a note** (also in AGENTS.md). Anything noticed while doing a task, not only
   a review finding (a limit, a gap, an unchecked claim, a step that could not
   run for a reason other than a missing toolchain target), ends as a fix in
   the same PR, a task in `TODO.md`, or invalid with the test that guards it.
   A report or document that says "noticed", "known limit" or "not verified"
   with none of these is unfinished.
