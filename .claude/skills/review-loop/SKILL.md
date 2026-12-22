---
name: review-loop
description: >-
  Run /code-review on the current PR or diff in rounds, fix every valid
  finding, track valid findings that don't belong in this PR, and stop when a
  round brings no new valid finding in code or tests. Use on your own, without
  being asked, once a PR is marked ready for review and before it merges (a
  draft is not reviewed); also when asked to review a PR or diff.
---

Review and fix in rounds, in this same turn, with no timer or wakeup. Start
it yourself: a PR is not ready to merge until a run has finished
(pr-maintenance, "Merge"). The rounds below, ten and at most two extra
("Stop"), count per PR, not per run: starting it again does not reset them.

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
   rejects, run `make verdict-report` and put its output in the PR
   description (AGENTS.md, "Pre-1.0 flow"). Any REJECT-TO-ACCEPT line is
   either the owner's recorded answer or a defect to fix before review.
2. **Start the ledger:** a list in the PR description, under "Review
   ledger", one line a round (pr-maintenance, "Title and description"): the
   head commit it reviewed whole, the reviewer, and each finding in a few
   words with its judgement (fixed, tracked as which task, dropped and why,
   or invalid and why).
3. **Have the task scope.** The task text the reviewer is given ("Each
   round" step 1) is the task scope in `docs/tasks/<id>.md` as the PR's head
   has it. Tell the reviewer to try `must_not_change` first. A finding in
   a line this PR adds or changes is inside, whatever `changes` lists. A
   valid finding in text the PR did not touch, outside `changes` and
   `done_when`, a wrong sentence included, is "not in this PR's scope" for
   step 4, and one task may hold several; one that shows the scope itself
   is wrong (a site it misses, a line already done) is fixed in the scope.
   What every PR carries is always inside:
   `TODO.md`, `CHANGELOG.md`, the milestone file, the task document's
   header and the commit message.

## Each round

1. The reviewer ("Who reviews") reviews the PR. Every round, the last included, reviews the
   whole PR: its one amended, rebased commit (pr-maintenance) against main,
   `git diff origin/main...HEAD` after a fetch, and its message, `git log -1
   --format=%B`, whose body is the squash-merge body (pr-maintenance). Never
   review a fix alone: not the patch between two pushes, not a diff from an
   earlier head, not a list of what changed since the last round. A round
   given less than the whole commit is not a round.
   Give the reviewer the whole-PR diff command, the commit message, the
   task text (with no task, the owner's request) and the PR description as
   written (including the owner's answers, what was decided without asking,
   the ledger and the verdict report). Tell it what is not under review
   (DOC-T026):
   - The description's prose and its ledger are context for the round, not
     its subject. What AGENTS.md or docs/testing.md "Measured figures"
     requires in the description stays under review, among it the verdict
     report, the owner's answers, what was decided without asking and the
     judgement of the figures. The commit message stays under review.
   - The attribution lines that end a commit message or a description are
     the host's.
   - Line width and wrapping are a finding only where a stated rule is
     broken.
   - A point the ledger already judges is not raised again without new
     evidence; list those points in the round's prompt.
2. Judge every finding yourself against the code and the cited sources. The
   reviewer's severity is a hint, not a judgement. A finding the ledger
   already judges is not re-argued.
3. Valid and belongs in this PR: fix it at its cause. Where the reviewer
   offers a structural fix and a narrower patch, take the structural one or
   say in the ledger why not. Every fix comes with a test that fails without
   it, unless it only fixes wording (AGENTS.md, "Review findings").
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
   `take-task` skill, section 5), re-run
   `make verdict-report` if a fix touched verification code, commit as the
   PR requires, and push.

Code and tests come first: findings about wording, comments, citations or
task text are collected and fixed together, unless they make a statement
false (fix those at once).

## Stop

When a round up to the ninth brings no new valid finding in code or
tests, push the collected wording fixes, if any. If the PR changed after
the head that round reviewed (collected wording fixes, a false statement
fixed at once, or a rebase that changed the commit), run one more round on
the whole PR, as "Each round" step 1 says, and stop when a round brings no
new valid finding (from the tenth round on, the paragraph below decides);
otherwise stop there. A push, a rebase included, leaves the commit
unchanged when
`git diff <reviewed-head>~ <reviewed-head> | git patch-id --verbatim` and
the same for `HEAD` print the same non-empty ID (`--verbatim` needs git
2.39 or later; older git prints nothing) and `git log -1 --format=%B <head>`
prints the same message for both heads; `--verbatim`, not `--stable`, because
`--stable` ignores whitespace. Any other push, such as a fix or a rebase
that resolved a conflict or renamed a task, changed the commit. This holds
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
unchanged, whether a fix, a tracked task or a rebase. That push reopens it
for one more round on the whole PR, an extra round; one extra round covers
every push since the last round, reviewing the latest head whole. There are
at most two extra rounds in all, rounds 11 and 12. After the twelfth round,
fix only a real defect, track as above, run no further round, and merge the
head. The owner ruled so in the Claude conversation (DOC-T024): the extra
rounds on 2026-12-15, after PR #283's head, a rebase pushed after its last
round, merged unreviewed; one round for several pushes, and only real
defects fixed from the tenth round's findings on, on 2026-12-16. So the head that merges is identical, by patch ID and message,
to the head the last round reviewed whole, unless it was pushed after the
twelfth round.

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
