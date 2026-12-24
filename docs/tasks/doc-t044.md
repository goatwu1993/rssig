# DOC-T044 docs: Hold each open task in a file of its own

Task detail for **DOC-T044** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by DOC-T043 (PR #383).

## The answer

2026-12-23, in the Claude conversation, a prompt that let the owner choose
several options. "I" in an option is the coordinating session. The question:

> Which harness changes should I carry out? Evidence from today: all 33 of the
> last 33 commits on main touched TODO.md, the harness PR #352 was rebased ten
> times with three conflicts there, and its review rounds 2 to 7 found almost
> only wording in a follow-up task's document.

The owner chose one option, "One file per task (Recommended)":

> Each open task becomes docs/tasks/\<id>.md with fields (type, title,
> milestone, waits_for, owner_decision). TODO.md's list, the next task number
> and make status are derived from the files; milestones/0.4.0.txt goes away.
> Pro: removes the file every PR conflicts in, and status stops parsing prose.
> Con: one migration PR over 279 entries that every open PR must rebase over
> once; changes AGENTS.md "Task tracking"; I would stop refilling slots for
> about an hour to land it.

Each open task moves. The option counted 279, and
`git show 015d32c:TODO.md | grep -c '^- \[ \] \*\*'` prints 292.

## Why

Every pull request edits `TODO.md`: each of the 49 commits on `main` from
2026-12-22 (00:00 UTC) to `47ae8cc` changed it
(`git log --since=2026-12-22T00:00:00Z --format=%h 47ae8cc`, and the same with
`-- TODO.md`). Two open pull requests then conflict there.

## What it touches

The move rewrites the file every session edits, so it needs a moment when no other
pull request is open, or each open one rebases over it; and the checks of today's
form are replaced in the same change, with tests that fail on the old mistakes
(DOC-T027). Read at least:

- AGENTS.md "Task tracking" and the "Next task numbers" table;
- `scripts/status.sh`, `tests/repository/tasks.rs` and
  `tests/repository/milestones.rs`, which read the entries;
- the `take-task` and `pr-maintenance` skills;
- [harness.md](../harness.md#not-taken).

## What is open

The task's session decides these, and tells
(AGENTS.md "Pre-1.0 flow", item 2):

- what `TODO.md` becomes: a generated file or none. A committed list that
  every pull request changes would conflict as today, against the option's
  "removes the file every PR conflicts in";
- what happens to a finished task's file. Today a finished task's document is
  deleted (AGENTS.md, "Task tracking"), and a task with none leaves no file. A number derived from the files
  must not give a finished task's number again;
- how two pull requests that take one number are caught. Today a row of "Next
  task numbers" conflicts in git;
- where a task's priority lives after the move: today it is the P0 to P3
  section of `TODO.md` that holds the entry, and none of the option's fields
  holds it. This is undecided. Dropping it would change a step of
  `coordinate-release`, so that would be asked with the steps below;
- when the migration lands, with the coordinating session, so that the open
  pull requests rebase once.

It asks first (item 1), and its entry is marked for the first of these:

- the skill steps the move replaces. The option names AGENTS.md "Task
  tracking" and no skill, and replacing a step is not
  [skill upkeep](../glossary.md).
  `git grep -n -e TODO.md -e milestone -e "Next task numbers" -- .claude`
  finds the lines; the other lines it finds need new words only. The steps:
  - `pr-maintenance`: "One commit" removes the finished task's entry and takes
    a new task's number from "Next task numbers", raising it; "Titles and
    merge messages" reads a title's type and ID from the entry, and titles a
    change to `TODO.md` or to a milestone file alone without a task ID; the
    description gives each follow-up's line in `milestones/<version>.txt`;
  - `coordinate-release`: the next release is found by the milestone files
    (section 1); a release's tasks are written as the lines of one (2); tasks
    start in the release document's order, then by `TODO.md`'s priority (3); a
    task is finished when its entry is gone, a follow-up takes a line in the
    milestone file, and lines move in a pull request of their own (4); and
    `cold-start.md` asks whether the milestone's task list can be computed;
  - `take-task`: a task is found by its entry, which leaves `TODO.md` with the
    work; a follow-up takes its line in the milestone file, and `scope.md`
    names that file's version;
  - `owner-question`, section 3: an answered task drops its "(owner decision)"
    marker, gains an "Owner decision (PR #N)" line and is removed by the pull
    request that carries the answer out, or at once when the answer keeps
    today's behavior; an unanswered question stays in `TODO.md` as such a
    task;
  - `review-loop`: "Before round 1" names `TODO.md` and the milestone file as
    what every pull request carries, and a finding is tracked as a task in
    `TODO.md`.

  The task's session asks about these with the `owner-question` skill before it
  changes them;
- a change to AGENTS.md beyond what "Task tracking" needs for this answer,
  which approves that change and no other. "Start here" names `TODO.md` too.
