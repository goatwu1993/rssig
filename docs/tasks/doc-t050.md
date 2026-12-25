# DOC-T050 docs: Check a change's new sentences against the code before a review

Task detail for **DOC-T050** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by LIB-T037 (PR #385).

## Source

The "Review ledger" of PR #385 (LIB-T037), reviewed whole in each round:

- rounds 3, 4, 5, 6 and 7 found nothing in code or tests. Round 3 found an
  item that the scope's `changes` left out, and rounds 4 to 7 each found
  sentences that said more or other than the code does: in a document, a
  comment or the commit message;
- before the push after round 5, two read-only subagents read every comment
  and document sentence of the commit against the code, and a third checked
  the rewording. The ledger counts 25 inexact sentences, and one assertion
  weaker than its comment;
- rounds 6 and 7 still found such sentences, and round 8 found none.

Each of those rounds cost a whole-commit review on the model the scope named,
a push and a CI run. The read made after round 5 found more in one pass
than the ledger lists for those five rounds together.

## The task

Add the read to what a session does before a review of a pull request that adds
or changes sentences about the code, or opens a task:

- what is read: each sentence the commit adds or changes in a comment, a doc
  comment, a document under `docs/`, the task scope and the commit message,
  and the entry and document of each task it opens (a count of
  2026-12-24 over PRs #323 to #420 found false sentences more often about other
  tasks, documents or history than about code);
- against what: the code and the tests at the head and, for a new task's text,
  the tasks, documents and pull requests it names, sentence by sentence, with
  the reader told to report a sentence that is false, that holds without the
  exception the code makes, or that names something the tree does not have;
- by whom: a subagent that did not write the change. PR #385 used a smaller
  model than the round's reviewer; the task's session says which, and why;
- where the rule lives: the `review-loop` skill's "Before a review", which adds
  a check and changes neither who decides, the review nor what merges
  (AGENTS.md, "Ask the owner first"). The harness's version rises with it
  ([harness.md](../harness.md)).

The session weighs first whether the read pays: it is one more subagent run on
every such pull request, and PR #385 is one pull request. The ledgers of the
pull requests merged since are the evidence to count: rounds that found wording
alone, and whether a read of this kind was made before the first review.

## What it is not

- [DOC-T048](doc-t048.md) holds "Figures in prose" (every figure of a record
  stands in one of its tables), which reads no sentence without a figure
  against the code. If DOC-T048's session takes this read as one more
  candidate, this task closes with it.
- `make mutants` is the mutation run itself, and BUILD-T039 adds a run that breaks
  each rule of `scripts/pr-check.sh`. Both test tests, not sentences.
- The `review-loop` skill, "Each review", already has a fresh subagent
  check a statement that a fix newly makes, before the push. This task is the
  same read before a review, of every sentence the change adds.
- [harness.md](../harness.md), "What a test can hold, a test holds", already asks
  for fewer sentences. This task is for the ones a change still writes.
