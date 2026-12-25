# The harness

Version 25 of the harness; [its history](harness-history.md) has each one, and
the reasons.

- The harness is AGENTS.md, the project skills and the checking scripts
  ([glossary](glossary.md)). One line starts a session: "Take <ID>" or
  "Coordinate the next release".
- The version rises when a change to one of them changes what a session does.
  That pull request raises it here and adds `### <number>: <title> (<date>)`
  last under the history's "Versions"
  (`the_harness_version_is_the_history_pages_last`). A rebase that finds the
  number taken takes the next.
- A change to another document's rule, such as testing.md "Measured figures",
  raises none (DOC-T046 holds this open).
- A pull request that builds an answer listed under the history's "Answered,
  not yet on main" removes that row.

## What a test can hold, a test holds

For every document, task and decision entry, in this order of choice:

1. a test case, or a check in `make pr-check`;
2. where no test can hold it, a row or a field: the fact, its source, its
   reason;
3. prose, only where neither can carry it.

A document keeps:

- a reason, a citation, an owner's answer, a pinned decision;
- what a user needs: a migration note, the output contract in
  [cli.md](cli.md) and [library.md](library.md), [boundaries.md](boundaries.md);
- the name of the test that holds a fact.

A fact is written once; what else needs it links to it.

To take out a sentence that a test holds:

1. Name the test.
2. Break the behavior once, and see that test fail.
3. Delete the sentence. No test failed: write the test first.

For a decision entry, [Length and shape](decisions.md#length-and-shape) alone
applies.

## Forms

| Text | Form | Checked by |
|---|---|---|
| a pull request's description | pr-maintenance, "Description" | `make pr-check` |
| its `verdict_moves` | as CI's verdict report writes a move | `scripts/ci-state.sh verdicts` |
| a commit's message | pr-maintenance, "Titles and merge messages" | `make pr-check` |
| a task's entry | [TODO.md](../TODO.md#prioritized-roadmap) | `tests/repository/tasks.rs` |
| a task's document | [scope.md](../.claude/skills/take-task/scope.md) | `tests/repository/forms.rs` |
| a milestone's tasks | `milestones/<version>.txt` | `tests/repository/milestones.rs` |
| a decision entry | [Entry format](decisions.md#entry-format) | `tests/spec.rs` |
| a changelog line | the head of [CHANGELOG.md](../CHANGELOG.md) | `tests/repository/tasks.rs` |
| a name of code, a quotation of AGENTS.md or [testing.md](testing.md) | as the source has it | [repository checks](testing.md#repository-checks) |
| progress | never written | `make status` |

## Size limits

Over a limit, the check fails and prints what to cut.

| Limit | Cut | Checked by |
|---|---|---|
| a description, its ledger left out: 1,200 words; an item: 40 words; a ledger row: 50 words; all of it: 60,000 characters | cut first how the work went, then what a test or a linked file shows; never `owner_answers`, `decided_without_asking` or `not_checked` | `make pr-check` |
| a task's document: 600 words | cut first history and what is finished; never `done_when`, `ask` or an owner's answer | `tests/repository/forms.rs` |
| a task's entry: three lines | cut first history and detail, to the task's document; never the title, a marker or an owner's answer | `tests/repository/tasks.rs` |
| a line of a task's entry: 120 characters | wrap the line, which still counts toward the entry's three | `tests/repository/tasks.rs` |
| a decision entry: 250 words | as [Length and shape](decisions.md#length-and-shape) says | `tests/spec.rs` |
| a changelog line: 120 characters | to one change | `tests/repository/tasks.rs` |

- What was longer when its limit came is listed in
  `tests/repository/task-documents.txt`, `tests/repository/task-entries.txt` and
  `tests/repository/task-entry-widths.txt`.
  `make pr-check` fails when a list grows; take a line out or lower it when you
  shorten the text.
- A document listed there needs no form until it is rewritten.

## The cold-start audit

The harness's own test, run before a milestone starts: a session with a clean checkout, given one line,
reports each step the repository does not answer
([the prompts](../.claude/skills/coordinate-release/cold-start.md)).

## Not taken

- `TODO.md` from one file a task: chosen 2026-12-23, not built (DOC-T044).
- One changelog fragment a change; decision entries as files.
- What else was offered: [the history](harness-history.md#offered-and-not-taken).
