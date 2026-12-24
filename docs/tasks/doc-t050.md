# DOC-T050 docs: Check a change's new sentences against the code before round 1

Task detail for **DOC-T050** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by LIB-T037 (PR #385).

## Source

The "Review ledger" of PR #385 (LIB-T037), a high-risk pull request reviewed
whole in each round:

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

Add the read to what a session does before round 1 of a pull request that adds
or changes sentences about the code, or opens a task:

- what is read: each sentence the commit adds or changes in a comment, a doc
  comment, a document under `docs/`, the task scope and the commit message,
  and the entry and document of each task it opens (the false sentences
  counted there were more often about other tasks, documents or history than
  about code: [doc-t058.md](doc-t058.md), "The count of 2026-12-24");
- against what: the code and the tests at the head and, for a new task's text,
  the tasks, documents and pull requests it names, sentence by sentence, with
  the reader told to report a sentence that is false, that holds without the
  exception the code makes, or that names something the tree does not have;
- by whom: a subagent that did not write the change. PR #385 used a smaller
  model than the round's reviewer; the task's session says which, and why;
- where the rule lives: the `review-loop` skill's "Before round 1", which adds
  a check and changes neither who decides, the rounds nor what merges
  (AGENTS.md, "Pre-1.0 flow", item 2). The harness's version rises with it
  ([harness.md](../harness.md)).

The session weighs first whether the read pays: it is one more subagent run on
every such pull request, and PR #385 is one pull request. The ledgers of the
pull requests merged since are the evidence to count: rounds that found wording
alone, and whether a read of this kind was made before round 1. A first count
is in [doc-t058.md](doc-t058.md), "The count of 2026-12-24"; it does not say
which pull requests made such a read.

## What it is not

- [DOC-T048](doc-t048.md) holds "Figures in prose" (every figure of a record
  stands in one of its tables) and "Mutants before round 1" (a mutation run
  over the functions a branch changes). Neither reads a sentence that holds no
  figure against the code. If DOC-T048's session takes this read as one more
  candidate, this task closes with it.
- `make mutants` is the mutation run itself, and BUILD-T039 adds a run that breaks
  each rule of `scripts/pr-check.sh`. Both test tests, not sentences.
- The `review-loop` skill's "Each round", step 3, already has a fresh subagent
  check a statement that a fix newly makes, before the push. This task is the
  same read before round 1, of every sentence the change adds.
- [harness.md](../harness.md), "Write less, check by machine", already asks
  for fewer sentences. This task is for the ones a change still writes.
