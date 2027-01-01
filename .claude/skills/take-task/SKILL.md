---
name: take-task
description: >-
  Take one task from TODO.md from start to merge: check that it is free,
  claim it with a draft pull request, fill the description's form before any
  code, do the work, have it reviewed, merge and report. Use when asked to
  take, do or work on a task by its ID ("Take CRL-T129"), when you choose a
  task yourself, or when asked to take over a task whose session stopped
  ("Take over CRL-T129").
---

- "Take <ID>" is the whole instruction; "Take over <ID>" is section 7.
- The command of each GitHub step: [commands.md](../pr-maintenance/commands.md).
- A step the repository does not answer is a gap: fix it or open a task.

## 1. Before any work

| Read | Stop, and say so, when |
|---|---|
| the entry in `TODO.md`, and `docs/tasks/<id>.md` if there is one | no entry is open: name the commit that has the ID in its subject or under "Also finishes" (`git log origin/main --grep <ID>`, after `git fetch --unshallow` in a shallow clone), and its follow-ups |
| `make status` | an open pull request, draft or not, names the ID in its title; none could be listed: list them with your own tool, `#<n> (draft)  <title>` a line, and give the file as `STATUS_PULLS`. Exit 1 with "no milestone with an open release task" is no error: the pull requests are printed all the same |
| `waits_for` in its document, "Waits for <ID>" in its entry | it names an open task |

## 2. Claim it

Before any question to the owner:

1. Take the branch the session was given, or one named for the task, from the
   latest main.
2. `git commit --allow-empty`: the pull request's title as subject
   (pr-maintenance, "Titles and merge messages"), then the attribution lines.
3. Write the description: the form with `task: <ID>` alone, or with the
   question of section 4 too.
4. `PR_CHECK_DESCRIPTION=<file> make pr-check`, push, open the draft.
5. List the open pull requests again. If another names the task, the lower
   number holds it and the other closes. A draft that section 7 opens is no
   such other.

A draft is not reviewed.

Work the owner gives, by an answer or a request, may have no ID. A change of no
task (pr-maintenance, "Titles and merge messages") stays without. Claim other
work with the first number of its scope, from
[Next task numbers](../../../TODO.md#next-task-numbers) on, that no open pull
request's title has; a pull request of other work that took it too is no rival,
and the higher one takes the next. The claim's commit is empty as any, and its
description holds the owner's words in `owner_answers`, since no entry does. The
commit of the work raises the table past that number, writes no entry, and adds
the milestone line when the work belongs to one.

## 3. The form, before any code

1. Fill the whole form (pr-maintenance, "Description"). `changes` has every
   site, `must_not_change` what a reviewer tries to break first, `done_when`
   what someone else can run, each `shown: not yet`. A new parser, or public
   function that takes untrusted input, names in `changes` the
   fuzz target added or the one that reaches it
   ([fuzzing.md](../../../docs/fuzzing.md)).
2. More than one pull request can hold: split it; the rest is a new task.
3. What the form cannot settle and could mean accepting more: evidence or the
   owner first, never a guess.
4. A fresh subagent, given the form, the entry, its document and the
   repository, checks each field against the tree, and that a reviewer can
   tell from it whether a finding is inside the task. Fix what it finds.

A task gets a document only for what its entry and the form cannot hold
([scope.md](scope.md)).

## 4. When the owner decides

For "(owner decision)" with no recorded answer, or a point of AGENTS.md, "Ask
the owner first":

1. Claim first, with `owner_answers`: the `question`, or `being prepared`, and
   `answer: not answered`.
2. Send the description with an item for each question before the prompt opens:
   the coordinator counts them there. Ask with the `owner-question` skill. What does not depend on it goes on.
3. The answer rewrites `changes`, `must_not_change` and `done_when`; section
   3, step 4 again.
4. One pull request carries the record and the work. A task split after its
   answers: the first one records them all, and each task left holds its own
   (`owner-question`, section 4, "the work is left to a later pull request").

## 5. The work

AGENTS.md, "Code", gives the order. An agent you start for any part of the task
runs on Opus at low effort (owner, 2026-12-29). Before every later push, after
the amend:

1. `make quick`
2. the tests the commit adds or edits, and those of the code it edits
3. `PR_CHECK_DESCRIPTION=<file> make pr-check`

| When | Then |
|---|---|
| no result or exit code shows the change (an order of requests, a cost) | a unit test that fails without it, named in `done_when` |
| no behavior changes | no fixture or case, but the missing one a task is there to add; each new test or case is seen to fail once on a broken copy |
| the members or codes a result carries change (not message text) | a [migration note](../../../docs/library.md#migration-notes) |
| the change rests on a figure | [measured figures](../../../docs/testing.md#measured-figures) |
| you write a document, a task or an entry | [the docs rule](../../../docs/harness.md#what-a-test-can-hold-a-test-holds) |
| something in `must_not_change` would move | stop, rewrite the form, ask where AGENTS.md says so |
| a real defect or gap outside `changes` and `done_when` | a new task; one may hold several |

## 6. Ready, review, merge

1. Before marking ready: `changes` matches the diff, and the commit holds its
   bookkeeping (pr-maintenance, "One commit").
2. Each follow-up has its entry and, when this task is in a milestone whose
   release task is open, a line in that file: `required` or `if-ready` (coordinate-release, "The lines").
3. Mark ready; run the `review-loop` skill.
4. Merge and report (pr-maintenance, "Merge"). Add each place where the
   repository left you guessing. Another session started yours: send it one
   message too, with the merge commit, or with what stops you.

## 7. "Take over <ID>"

On the word of the owner or the coordinating session, when the task's pull
request is open and its session has stopped. No such pull request: section 1.

1. Fetch its branch; open no second pull request. Rebase only when
   pr-maintenance, "Rebase", says.
2. Check the form again (section 3, step 4).
3. Go on: the task alone in the form, section 3; a whole form, section 5;
   ready, the review, from its ledger.
4. An earlier question is answered only if `owner_answers` has the owner's
   words; else ask again.
5. The branch refuses your push: push to your own, open a draft that names the
   old pull request, and ask the owner to close the old one.
