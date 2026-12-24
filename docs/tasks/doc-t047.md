# DOC-T047 docs: Write the merge window into the coordinate-release skill

Task detail for **DOC-T047** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by [DOC-T043](doc-t043.md).

## The answer

2026-12-23, about 17:18 UTC, in the Claude conversation, a selection prompt. A
second agent checked the question and its options before it was shown. Before
it the owner had typed: "hmm merge window seems like a good idea?" The
question:

> Each merge to main makes every other finished high-risk pull request (code,
> cases, rules or harness) rebase and wait for CI again (19-28 minutes from
> push today), often with a new review round too. So they merge one at a time;
> 9 are open. When may one merge without that rebase?

The owner chose "Never: keep one at a time":

> The rule stays. The coordinating session hands out turns to one high-risk PR
> at a time, as it began today. Pro: a high-risk PR's exact merge result passes
> CI before it reaches main. Con: the others wait out each turn, asked for at
> 35-60 minutes (CI plus a review round), so about 1-2 high-risk merges an
> hour; the 9 open ones would take 5 hours or more. Changes the coordinating
> skill only.

Not chosen: "No shared file (Recommended)", to merge as it is when GitHub
shows no conflict and main changed none of the files the pull request changes
since its last rebase, the changelog, `TODO.md` and the release's task list
aside; and "Whenever there is no conflict", the rule of a low-risk pull
request for every one. Both options also said "While main is red only the fix
merges".

## The practice

What the coordinating session did on 2026-12-23, which the answer keeps. No
skill states it yet.

- A session whose high-risk pull request has stopped its review, and only
  waits for a rebase and CI on the latest main, tells the coordinating session
  its number and head.
- The coordinating session gives turns one at a time, first asked first
  served. It tells every working session when a turn opens and which merge
  commit closed the last.
- A turn is sized for CI and the one review round that a changed commit needs:
  45 to 60 minutes.
- The others push and review as usual, and do not merge during a turn. A
  low-risk pull request that is ready waits too: it merges right after a
  turn's merge, or when no turn is open, as inside one it would move main
  under the turn's CI.
- The session that holds the turn merges its own pull request when the rules
  allow.
- If the coordinating session is silent, the next in the announced order takes
  its turn five minutes after the previous merge.

It was used for #378 (`ac2bfdd`); #371 (`e9c6021`) had merged just before,
under a one-off hold that led to it. #379, #381 and #374 were next, in that
order. At 17:28 UTC #379 gave up its turn, as its round had found a false
statement; #381 took it and merged at 17:46 UTC as `2465736`, and #379 then
took the next turn.

## What the first evening of turns showed

As the coordinating session reports it, for this task's session:

- Only the merge waits for a turn. A session may push its rebase before its
  turn (the environment of the CMS-T017 session has a hook that requires
  committed work to be pushed), and such a push goes stale when another pull
  request merges first.
- A pull request whose review has stopped and that needs only CI goes ahead of
  one that still needs a round, by the coordinating session's rule that "a
  holder not ready when its turn opens is skipped for the next ready one",
  which no skill states. PR #385 merged ahead of PR #388 and PR #383 this way,
  and PR #389 ahead of PR #383, in the order of the line as the coordinating
  session reports it. PR #391 also merged ahead of PR #383, put there by the
  coordinating session.
- PR #387, low-risk, merged when the holder, PR #388, was one CI job from green: one context line changed,
  so #388 rebased, ran CI and a review step. A gap is now asked for before such a merge; no skill says so.

## What is open

- how a session with no coordinating session orders its merge;
- how long a turn may be held. One data point, reported by the session that
  worked TEST-T057 and not verified beyond the merge time: its turn for PR #374 on
  2026-12-23 took 24 minutes (opened 18:22, merged 18:46 UTC) for the rebase,
  round 11 and CI;
- whether a low-risk pull request must wait for a turn to end: the practice
  says so, and the owner's option covers high-risk ones alone, so writing that
  wait into a skill is asked first (the `owner-question` skill). The task can
  be finished for high-risk turns without it, so its entry is not marked
  "(owner decision)";
- where an open turn and its queue are recorded: today only in messages
  between sessions and in the coordinating session's scratch notes, which a
  replacement coordinator cannot read, while `coordinate-release` says that
  everything it knows is in the tree or on GitHub.

The answer approves writing the turns of high-risk pull requests into the
`coordinate-release` skill. A change to AGENTS.md, or to another skill that is
more than
[skill upkeep](../glossary.md), is asked first.
