---
name: coordinate-release
description: >-
  Coordinate a release from the repository alone: read what the milestone
  holds and where it stands, start one session for each task, follow each
  merge, keep the owner told with a computed progress count, and cut the
  release. Use when asked to coordinate, plan or report on a release or a
  milestone, or to say what is left or what the owner must decide.
---

- You take none of the milestone's tasks: you start sessions, read what they
  merge and tell the owner.
- Everything you know is in the tree or on GitHub. A list you keep in a scratch
  file is a gap: fix it or open a task.

## 1. Where things are

| What | Where |
|---|---|
| the goal and the exit criteria | the release task's document, `docs/tasks/<release task>.md` |
| the tasks | `milestones/<version>.txt` |
| done / total, what holds each open task, what waits for the owner | `make status`; `ID(#n)` marks a task a pull request names |
| what merged, and what each decided | `git log --first-parent origin/main`, and its pull request's description |
| how a release is cut | [the release checklist](../../../docs/release.md#release-checklist) |

The next release is what `make status` prints with no version: the lowest whose
release task is open. None, and the last tag is on the remote
(`git ls-remote --tags origin`): section 2. The tag is missing:
with the bot's pull request "build: release <version>" open, go on at the
checklist's step 3; once it is merged, the `Release please` run on its commit
says why. A later milestone may be
planned beside it on the owner's word; none of its tasks starts.

## 2. Starting a milestone

The owner gives the goal; do not infer one.

1. Run the cold-start audit (section 6) and close what it finds.
2. Open the release's task. Its document has the goal and exit criteria that
   can be checked, and under "Order" the order of the goals when the owner gave
   one or a goal needs another first: no list of tasks and no count.
3. Write `milestones/<version>.txt`. Whether an `if-ready` task that the last
   release left open joins is yours to decide. The last release's file takes no
   line more: only a milestone whose release task is open does.
4. The owner confirms the goal and the list before the pull request that holds
   them merges; until then it is a draft.

## 3. Starting sessions

1. One session a task, started with one line: "Take <ID>". A session, not a
   subagent: the owner can step into it. With a tool that starts a session,
   start it; with none, give the owner the lines.
2. First the required tasks that wait for the owner's decision, in the printed
   order, at most three open questions at once: each question of a prompt counts,
   whichever task asks it, and a session of these tasks that has not asked yet
   counts as one. At three, start no other of these tasks. Each asks in its own
   conversation. You neither answer nor relay an answer.
3. Then the ready list, by the first of these that tells two tasks apart: the
   release document's "Order", a task others wait for first, `TODO.md`'s
   priority. The release task is last.
4. `Open pull requests: not read`: start nothing.

| Limit | Is |
|---|---|
| sessions at work | three, unless the owner says another number; one that waits for the owner or for a release's tag does not count |
| never together | a task and one it waits for |
| model | Opus at low effort, whatever the task (owner, 2026-12-25) |

## 4. Following the work

A session you started sends you one message when it has merged or cannot go on.
One that stopped sends none: before you go idle while a session runs or waits, or a
release under way has no tag yet, set a wake-up an hour ahead with your
scheduling tool; with no such tool, ask the owner to write to you.

At each message from a session or the owner, each merge and each wake-up:

1. `git fetch origin main && git checkout --detach origin/main`, then
   `make status`.
2. `git log --first-parent --format='%h %s' <commit>..origin/main`, from the
   commit of the last report; without one, say so.
3. For each merge: its task is finished when the entry is gone from `TODO.md`.
   Read `decided_without_asking` and `follow_ups` of its description. Each
   follow-up has a line in the milestone, unless the finished task was in no
   open one.
4. Main is red: the session that turned it red repairs it first; start one for
   it when that session is gone.
5. `make status` lists a scheduled fuzz run to handle, and neither an open pull
   request nor a session at work names it: start one session, with "Handle fuzz run <run ID>: docs/fuzzing.md, A scheduled run to handle".
   `Scheduled fuzz runs: not read`: read them with your own tool and give them as
   `STATUS_FUZZ` (the head of `scripts/status.sh`); if you cannot, tell the owner.
6. Tell the owner (section 5). Start the next session when a place is free,
   first one for the harness, documents, CI or the workflow.

Sessions merge their own pull requests; there is no queue.

### The lines of a milestone

They are yours to move, in a pull request titled `docs: <what moves>` that
changes only `milestones/`, its `changes` giving each ID and why.

| Line | When |
|---|---|
| `required` | an exit criterion or a required task needs it; or it names a file wrongly accepted or rejected, a crash, a cost over a stated bound, or a changed code or member of a file's result; or the owner put it there |
| `if-ready` | all else |
| `out <ID>` | a task taken out: a line is never deleted |

A task an exit criterion names leaves `required` only on the owner's word.

### A session that stopped

Its pull request's head is more than a day old, and the session its
`Claude-Session` line names does not answer or is archived: tell the owner and
start "Take over <ID>", or for a fuzz run the line of step 5 again. A draft with `answer: not answered` waits for the
owner.

## 5. What the owner is told

After each merge, and when asked:

- the first line of `make status`, as printed; never a count by hand;
- each merge since the last report: what it decided without asking, its
  follow-ups;
- the open pull requests, and the task of each;
- what waits for the owner: the ID, what it asks in a line, and whether it has
  a session;
- the commit of main the report covers.

### The last steps of a release

1. Every required task but the release task is done, and each exit criterion
   holds but one that only the release task can meet: a session takes the
   release task. Name the `if-ready` tasks still open.
2. From the release task's draft to the tag, only what pr-maintenance,
   "Merge", "no release under way", lets through merges, and you start a session
   for nothing else. The release task's session stopped: start "Take over <ID>"
   at once, since every other pull request waits for it.
3. The release task is merged: you do steps 3 to 5 of
   [the release checklist](../../../docs/release.md#release-checklist). Ask the
   owner to approve the runs of the bot's pull request, start the macOS and the
   fuzz run, and when all are green ask the owner to merge it. Never merge it
   yourself. The tag is there: tell each session whose merge waited to go on.

## 6. The cold-start audit

Before a milestone starts, on main; not for a change to AGENTS.md or a skill
(owner, 2026-12-24):

1. Run the two prompts of [cold-start.md](cold-start.md), each in a fresh
   subagent with a clean checkout.
2. Each gap it reports ends as a fix or a task.
3. The pull request that opens the release's task records it in `done_when`.
