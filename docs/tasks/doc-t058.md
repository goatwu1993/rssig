# DOC-T058 docs: Add what the sessions of 2026-12-24 reported about review rounds and the merge turn

Task detail for **DOC-T058** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Source

What the sessions of PRs #403, #404, #406, #408, #416, #417 and #418 told the
coordinating session when they finished. "(reported)" marks what only such a
report says; the rest can be read in the pull request's "Review ledger" or in
the repository. Each item names where its change goes. An item another open
task holds is under "Held elsewhere" and is not this task's.

## The merge turn

In the `pr-maintenance` skill's commands, the block that merges:

- **The last check does not look at CI.** The command that joins the last
  check to the merge call tests the label, the head and main, and not the
  head's checks. PR #417's session added that test by hand (reported). To
  add: the test, in the joined command.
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

## Ask first

- **Rounds after a push of documents alone: new evidence.** The owner answered
  "Every push, as today" on 2026-12-22 ([doc-t048.md](doc-t048.md), "Already
  answered"), not to be asked again without new evidence. Since then: PR
  #417, rounds 3 to 5 each followed a fix of text or a rebase and found one
  point in text, none and none; PR #408, round 3 followed a push of two
  sentences and a rebase and found nothing; PR #418, rounds 3 and 4 found no
  real defect. Against it: round 12 of PR #298 and round 12 of PR #392 each
  found a reject-to-accept effect late. The task puts this to the owner once,
  with these figures, and changes nothing without the answer.
- **"Dropped on purpose:".** The rule that deletes a finished task's document
  gives no place to list a fact left out on purpose, so a reviewer cannot tell
  dropped from lost. PRs #403 and #418 wrote such a line. The description's
  form is the owner's (2026-12-22), so the line is asked first.
- **Scope lines rewritten for the deletion.** No text says whether they need
  a new scope check; a new check before a merge is asked first.
- Anything else above that changes who decides, the review rounds or what
  merges. The rest adds a check or a command, or words a rule more clearly:
  skill upkeep ([glossary](../glossary.md)).

## Held elsewhere

Mutants before round 1: BUILD-T035, BUILD-T054 and [doc-t048.md](doc-t048.md).
Breaking each rule of `scripts/pr-check.sh`: BUILD-T039. Two builds in one
target directory: BUILD-T053 and [doc-t039.md](doc-t039.md). New sentences
against the code: DOC-T050. A follow-up's class: [doc-t049.md](doc-t049.md).
No round for a renumbering: [doc-t048.md](doc-t048.md), "Ask first". That a
behaviour is said in one place: [harness.md](../harness.md).
