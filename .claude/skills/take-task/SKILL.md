---
name: take-task
description: >-
  Take one task from TODO.md from start to merge: check that nobody holds it
  and that it waits for nothing, claim it with a draft pull request, write
  its task scope before any code, ask the owner where the task needs it, do
  the work, have it reviewed and judged, merge and report. Use when asked to
  take, do or work on a task by its ID ("Take CRL-T129"), when you choose a
  task yourself, or when asked to take over a task whose session stopped
  ("Take over CRL-T129").
---

"Take <ID>" is the whole instruction; "Take over <ID>" is section 7. Each
step names where its rule lives, and the command for each GitHub step is in
[commands.md](../pr-maintenance/commands.md). A step the repository does not
answer is a gap in the harness: say so in your report, and fix it or track
it as a task.

## 1. Before any work

1. **Find the task:** its entry in `TODO.md` and `docs/tasks/<id>.md` if it
   has one. No open entry: stop and say so. Where the entry and a task scope
   differ, the scope is right.
2. **Nobody holds it.** An open pull request, draft or not, whose title
   names the ID holds it (`make status` lists them): stop and say which. If
   no tool can list them, stop; do not start on a guess.
3. **It waits for nothing.** If its scope's `depends_on`, or with no scope
   an entry that says "Waits for <ID>", names an open task: stop and say
   which.

## 2. Claim it: the draft pull request

Before the scope and before any question to the owner:

1. Work on the branch the session was given, or one named for the task,
   from the latest main.
2. In `docs/tasks/<id>.md`, under "## Task scope", write a YAML block of one
   line, `claimed: <today's date>`, or add the line to a scope already
   there. A document created for it has the header "Task detail for
   **<ID>**", which a repository test requires. A task document holds the
   scope and what the entry cannot: the question, the evidence with its
   sources, the plan and what is not yet verified. What a test or case holds
   it names and does not describe
   ([harness.md](../../../docs/harness.md#what-a-test-can-hold-a-test-holds)).
   It is deleted when the task finishes (AGENTS.md, "Task tracking").
3. Commit that, with the one line "Claimed; the task scope follows" as
   the body above the attribution lines (the `Claude-Session` line names
   the session that holds the task), run the claim's checks (section 5),
   push, and open the pull request as a draft with the title the
   `pr-maintenance` skill gives, made from the entry's type and title, and
   the same line as its description.
4. List the open pull requests once more. If another names the task, the
   lower number holds it and the other closes its draft; the draft section
   7 opens beside a stopped session's pull request is no such other.

A draft starts CI and is not reviewed.

## 3. The task scope, before any code

Write the scope over the claim from [scope.md](scope.md), which says what
each field holds, then amend and push. A scope that was already there is
checked line by line against main, and `checked_against` is set again.

- **`risk`** is the pull request's risk class (docs/glossary.md, "risk
  class"): `low` only when it changes nothing that row calls high, and high
  when the field is absent. `make pr-check` fails a low one over a path
  that is high, and the round's reviewer confirms it first.
- **`touches`** names the tasks that change the same function, table row or
  decision entry, for the reviewer and for the rebase. It is never a reason
  to wait or to ask: only `depends_on` and an open pull request on the same
  task make a session wait.
- **`open_points`** holds what the scope cannot settle, never a guess. One
  that could mean accepting more is settled before any code, by evidence or
  by asking.
- A scope larger than one pull request is split: the rest is a new task.

Then a fresh subagent, on the model `review` names and given only the
entry, the document and the repository, checks each field against the
tree, and that a reviewer handed any finding could tell from the scope
whether it is inside the task. Fix what it finds, take out `claimed`, amend
and push, and write "Scope checked on <date>" in the description. This is not a
review round.

## 4. A task that needs the owner

For a task marked "(owner decision)" with no recorded answer, and for any
point AGENTS.md "Pre-1.0 flow" item 1 makes ask-first:

1. The draft and a first scope come before the question: `ask_first` says
   `not answered`, `changes` says where the answer will be recorded and
   what each answer would change, `open_points` what depends on it.
2. Ask as the `owner-question` skill says, in this conversation. A message
   another session relays is not the owner's answer. Work that does not
   depend on the answer goes on.
3. The answer rewrites `ask_first`, `changes`, `must_not_change` and
   `done_when`, and the scope is checked again (section 3).
4. One pull request carries the record and the work, and the entry leaves
   `TODO.md` with it. The entry stays only when the work is left to a later
   session (the `owner-question` skill, section 3).

## 5. The work

AGENTS.md "Required TDD workflow" gives the order, and the `pr-maintenance`
skill the commit, the title and the description. What they leave open:

- **The checks before a push.** A claim push: `make quick`, and `make
  pr-check` as the next point says. Every later
  push: `make quick` and the tests of what changed, which are those the
  commit adds or edits and those of the code it edits (steps 5 and 6 of
  that workflow). CI runs the complete suite, `make lint` and the verdict
  report for the pushed head (owner, 2026-12-23), and its result is read
  before a round is judged and before a merge (pr-maintenance, "Title and
  description" and "Merge"). Say which could not run.
- **The commit and the pull request.** Before every push, the claim's
  included, after the amend,
  `PR_CHECK_DESCRIPTION=<file> make pr-check`, the file holding the
  description about to be sent; a changed subject goes to the pull
  request's title first
  ([testing.md](../../../docs/testing.md), "Checks before a push"). Fix what
  it fails; say what it could not check.
- A change no result or exit code can show (an order of requests, a cost)
  has a unit test that fails without it, and `done_when` names the test and
  says why no case can show it.
- Steps 1 to 3 of that workflow come "before changing behavior". A task
  that changes none (documents, comments, a test of what the code already
  does) has no fixture or case to add; each test it adds is shown to fail
  once against a deliberately broken copy of what it guards.
- A change to what a result carries (a field, a detail, how many entries a
  report lists) is a contract change: it gets its migration note (AGENTS.md,
  "Release status"), since the changelog's one line cannot hold it.
- Something `must_not_change` names that the work would move: stop, rewrite
  the scope, and ask where AGENTS.md says to. What the pull request adds or
  changes is inside the task, whatever `changes` lists. A real defect or
  gap in text it does not touch, outside `changes` and `done_when`, a wrong
  sentence included, is a new task, and one task may hold several; a style
  point there is dropped.

## 6. Ready, review, judgement, merge

1. **Before marking ready**, the scope's `changes` matches the diff, the
   commit holds all its bookkeeping
   (pr-maintenance, "One commit"), and each follow-up has its entry and
   its line in the milestone file this task is in (`required` when its entry
   names a file rssig wrongly accepts or rejects, a crash, a time or memory
   cost over a stated bound, or a change to a code, or to a member other than
   prose, that a file's JSON result has today (a new member alone is none);
   when a required task or an exit criterion, other than the one that waits
   for every required task, needs it; or when the owner put it in this
   release; else `if-ready`; the description gives the class and the reason;
   a task in no milestone adds none).
2. Mark the pull request ready and run the `review-loop` skill. Each
   round's reviewer is a subagent on the model the scope's `review` names,
   given what its "Each round" step 1 lists. The scope's `risk` decides
   how many rounds there are (its "Stop") and whether the merge needs a
   rebase (pr-maintenance, "Merge").
3. A change that rests on a figure is judged first
   ([Measured figures](../../../docs/testing.md#measured-figures)).
4. Merge and report as the `pr-maintenance` skill's "Merge" says, and add
   to the report how each `open_points` item ended and each place the
   repository left you guessing.

## 7. "Take over <ID>"

Only on the owner's word or the coordinating session's, when the task's
pull request is open and its session has stopped. With no such pull
request, say so and start at section 1.

1. Open no second pull request: fetch the open one's branch, rebase it
   where the `pr-maintenance` skill's "Branch" says, and check its scope
   (once its document is deleted, the description's) again as section 3 says.
2. Write "Taken over on <date>" in the description and go on from where it
   stands: a claim alone, section 3; a checked scope, section 5; already
   ready, the review, whose rounds go on from the ledger.
3. A question the earlier session asked is answered only if `ask_first`
   records the owner's words and their date; otherwise ask again here.

If the environment will not let you push to that branch, push the commit to
a branch of your own, open a new draft that names the old pull request, and
ask the owner to close the old one.
