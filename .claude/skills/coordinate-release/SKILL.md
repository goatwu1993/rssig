---
name: coordinate-release
description: >-
  Coordinate a release from the repository alone: read what the milestone
  holds and where it stands, start one session for each task, follow each
  merge, keep the owner told with a computed progress count, and cut the
  release. Use when asked to coordinate, plan or report on a release or a
  milestone, or to say what is left or what the owner must decide.
---

A coordinating session takes none of the milestone's tasks itself: it
starts sessions, reads what they merge, and tells the owner. Everything it
knows is in the tree or on GitHub, but for who waits for a merge turn, which
it asks the session of each open high-risk pull request (its commit's
`Claude-Session` line). So a coordinator with no memory goes on where the last
one stopped. A list you find yourself keeping in a scratch
file is a gap in the harness: fix it or track it as a task.

## 1. Where things are

| What | Where |
|---|---|
| The release's goal and exit criteria | the release task's document, `docs/tasks/<release task>.md` |
| Its tasks | `milestones/<version>.txt` |
| Done / total, what holds each open task, what is in flight, which pull request has the merge turn, what waits for the owner | `make status`; `ID(#n)` marks a task a pull request names |
| What merged and what each merge decided | `git log --first-parent origin/main`; each squash commit's body and its pull request's description |
| How a release is cut | [the release checklist](../../../docs/release.md#release-checklist) |

**The next release** is the lowest version whose milestone file names a
release task that is still open; `make status` with no version prints it.
With none, and the last version's tag pushed
(`git ls-remote --tags origin`), section 2; not pushed, the owner owes the
tag. A later milestone may be planned beside an open one on the owner's
word, and none of its tasks is started.

## 2. Starting a milestone

The owner gives the goal of a version that has no file under `milestones/`;
do not infer one.

1. Run the cold-start audit (section 6) and close what it finds.
2. Open the release's own task. Its document holds the goal and the exit
   criteria, each one checkable, and no list of tasks and no count.
   `milestones/<version>.txt` holds the tasks: what the criteria need as
   `required`, the rest of what should land as `if-ready`.
3. An `if-ready` task the last release left open is in no milestone until
   this list is written, and whether it joins is yours to decide.
4. The owner confirms the goal and the list before work starts.

## 3. Starting sessions

- **One session a task, started with one line: "Take <ID>".** The
  `take-task` skill is the rest; a session that needs more shows something
  the repository lacks, which is added there, not to the prompt. A session
  and not a subagent, so that the owner can step into its conversation
  (owner, 2026-12-22). Where you cannot start one, give the owner the lines
  to start.
- **The owner's decisions first.** The required tasks `make status` lists
  as waiting for the owner's decision are started before anything else, in
  the order it prints them, at most three questions open to the owner at
  once. Such a session uses one of the working places below until it has
  asked, and none while it waits for the answer. Each asks in its own
  conversation: if the owner answers in yours, say which session to answer
  in. You do not answer for the owner, and a message you relay is not the
  owner's answer.
- **Which next.** From the ready list of `make status`: in the order the
  release task's document gives, then by
  `TODO.md`'s priority, a task that others wait for before the rest. Never
  one a pull request holds, and the release task last. When `make status`
  prints "Open pull requests: not read", start nothing.
- **How many.** Three working sessions, unless the owner names another
  number. Never together: two tasks that name the same file under
  `changes`, two that rename cases, fixtures or decision entries (except
  0.4.0's numbering tasks that its release task's document lists as running
  together, at most three at once: owner, 2026-12-24), a task
  and one it waits for. Before a task is taken it
  has no scope, so judge from the entries.
- **Model and effort.** High effort, on the model the task's `review`
  names; before a scope exists, by the `review-loop` skill's "Who reviews"
  read from the entry.

## 4. Following the work

On each check-in and each message from the owner:
`git fetch origin main && git checkout --detach origin/main`, then
`make status`, which reads the working tree (a coordinator keeps no local
changes). What merged is
`git log --first-parent --format='%h %s' <commit>..origin/main`, from the
commit the last report named; with no earlier report, start from
`make status` and say so. The tree is the record: do not wait for a session
to tell you, and keep a scheduled check-in where the environment offers
one. For each merge:

1. **Its task is finished** when the entry is gone from `TODO.md`. A commit
   that names the ID is not enough.
2. **Read its record:** the squash commit's body and the description's
   "Decided without asking" and "Follow-ups". Each follow-up has a line in
   the milestone file unless its own task was in none; none is dropped
   (owner, during 0.4.0: "collect all followup, never drop").
3. **Tell the owner** (section 5), and start the next session if a place is
   free.

**High-risk pull requests merge in turns**, by the label `merge-turn` (the
`pr-maintenance` skill, "Merge"), which you hand out:

- **Give it.** When no open pull request has it (after a merge, at once), give
  it to one with only its rebase and checks left and tell its session. Of
  several, first one for the harness, documents, CI or the development flow
  before a product one (owner, 2026-12-24: "just make sure the
  harness/docs/dev workflow is the priority"), then the first whose session
  told you, else the lowest number. Your own stand in the same line.
- **Take it off** all but the lowest number of several, and any low-risk one.
  When the holder's head and checks are as you saw them at a check-in sixty
  minutes ago or more, ask its session; with no answer by the next check-in,
  take it off and tell it.

**The milestone's lines are yours to move** (owner, during 0.4.0: "you
should decide if task should be in 0.4.0"), in a pull request of your own
with no task scope: titled `docs: <what moves>`, with no task ID in the
title, which would hold that task, changing only files under
`milestones/` and adding its changelog line, its description giving each ID
and the reason for its line there. A milestone's line changes its class and is
never deleted: a task taken out becomes `out <ID>` (the file's first lines say
why). A task an exit criterion names leaves `required` only on the owner's word.

**A session that stopped.** An open pull request whose head commit is more
than a day old and whose session (the one the commit's `Claude-Session` line names)
does not answer or is archived holds its task until someone takes it over:
tell the owner and start a session with "Take over <ID>". A draft whose
scope says `not answered` is waiting for the owner, not stopped.

## 5. What the owner is told

After each merge, and whenever asked how the release stands:

- the first line of `make status` as printed;
- what merged since the last report: each commit, what it decided without
  asking, its follow-ups;
- the open pull requests and the task each holds;
- what waits for the owner's decision, by ID: which have no session yet,
  and for a task a draft holds (`ID(#n)`) what its scope's `ask_first`
  says on its branch, not what `make status` prints;
- the commit of main the report covers.

Never a count kept by hand. When every required task but the release task
is done and its exit criteria hold, a session takes the release task and
follows the release checklist; tell the owner which `if-ready` tasks stayed
open.

## 6. The cold-start audit

Before a milestone starts, and before a change to AGENTS.md or a skill
merges, run the two prompts of [cold-start.md](cold-start.md), each in a
fresh subagent with a clean checkout. Each thing it reports as missing,
ambiguous, stale or contradictory ends as a fix or a task, and the run is
recorded in the pull request's description under "Checks". For a pull
request the audit runs once, on the head marked ready after the last change
to a skill's steps that the review did not ask for; what the audit's own
fixes change is covered by the review rounds, not by another audit.
