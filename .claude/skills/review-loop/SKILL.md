---
name: review-loop
description: >-
  Review the current PR or diff independently in rounds, fix every valid
  finding, track valid findings that don't belong in this PR, and stop when a
  round brings no new valid finding in code or tests. Use on your own, without
  being asked, once a PR's commit is pushed and before it merges; also when
  asked to review a PR or diff.
---

Review and fix in rounds, in this same turn, with no timer or wakeup. Start
it yourself: a PR is not ready to merge until a run has finished
(pr-maintenance, "Merge"). The ten rounds below count per PR, not per
run: starting it again does not reset them.

Why it works this way (the review loops of ten merged PRs, read on
2026-12-02, TEST-T031): of 44 real defects found in round 4 or later, 20 were
introduced by an earlier round's fix, 14 were in the first push and missed, 9
were findings already judged and raised again, and most were labelled nit
by the reviewer. The worst miss changed what rssig accepts and was read as
sound for six rounds.

## Who reviews

Choose the command by client for every round:

- **Claude Code** — run `/code-review`.
- **Codex** — run `/review`.

Use a fresh independent reviewer each round. Give the reviewer the diff,
task text, ledger and verdict report. Keep your own conclusions separate.
If the command is unavailable, report the blocker and leave the PR open.

### Claude Code model selection

- **Opus, high effort** when the PR touches trust, certificate path, CRL,
  revocation, timestamp, CMS or a format parser, or may move a verdict
  (`make verdict-report` can list a move).
- **Sonnet, high effort** otherwise: tests-only work, documentation, task
  tracking, build scripts, and refactors that change no JSON and no verdict.

In Claude Code, when unsure, use Opus. Why (owner, 2026-12-10, in the Claude conversation):
in two sessions of that day the Opus review rounds were 65% and 72% of the
session's cost, while the defects that mattered (a changed Decided
acceptance, a memory amplification, an issuer-matching break, a
revoked-to-good path) were all in PRs of the first kind.

## Before round 1

1. **Measure acceptance.** If the PR may change what rssig accepts or
   rejects, run `make verdict-report` and put its output in the PR
   description (AGENTS.md, "Pre-1.0 flow"). Any REJECT-TO-ACCEPT line is
   either the owner's recorded answer or a defect to fix before review.
2. **Start the ledger:** a list in the PR description, under "Review
   ledger", of every finding judged so far with its judgement (fixed, tracked
   as which task, or invalid and why) and the round, and the head commit
   each round reviewed.

## Each round

1. Run the command for your client from "Who reviews". Round 1 covers the whole PR. From round 2 on,
   review the whole PR and, separately, the fixes since the last round; a fix
   is new code and is where most late defects were. The PR is one amended,
   rebased commit, so take the fixes from the ledger's last reviewed head:
   `git range-diff <old-head>~..<old-head> HEAD~..HEAD` (or `git diff
   <old-head> HEAD` when main did not move).
   Give the reviewer the ledger and the verdict report, and tell it not to
   raise a finding the ledger already judges unless it has new evidence.
2. Judge every finding yourself against the code and the cited sources. The
   reviewer's severity is a hint, not a judgement. A finding the ledger
   already judges is not re-argued.
3. Valid and belongs in this PR: fix it at its cause. Where the reviewer
   offers a structural fix and a narrower patch, take the structural one or
   say in the ledger why not. Every fix comes with a test that fails without
   it, unless it only fixes wording (AGENTS.md, "Review findings").
4. Valid but not in this PR's scope: track it as a task (`TODO.md`, with
   detail in `docs/tasks/<id>.md` when it needs more than a few lines). A
   finding answered "document it or fix it" ends as a fix or a task, never
   as a note alone. Only a real defect or a real coverage gap becomes a
   task; a style point is fixed in this push or dropped with a reason.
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
6. Add the round to the ledger, run the checks AGENTS.md lists, re-run
   `make verdict-report` if a fix touched verification code, commit as the
   PR requires, and push.

Code and tests come first: findings about wording, comments, citations or
task text are collected and fixed together, unless they make a statement
false (fix those at once).

## Stop

When a round brings no new valid finding in code or tests, push the
collected wording fixes and run one more round on them; stop when that round
brings no new valid finding. Stop in any case after ten rounds (AGENTS.md,
"Pre-1.0 flow"); after the tenth, fix only a new finding you judge a real
defect, and track or drop the rest with a reason. Then report what was fixed,
what is tracked and where, and what was judged invalid, why, and which test
guards each reason.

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
