# DOC-T025 docs: Give an owner's answer pushed after the twelfth review round one round of its own

Task detail for **DOC-T025** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in PR #300's round 8.

## Owner decision

2026-12-23, in the Claude conversation, on what happens when a late answer
changes a high-risk pull request after round 12: "Review it once
(Recommended)": "Slower by 1 round, only after round 12; then only real defects
are fixed. Pro: an answer that makes rssig accept more never merges unread.
Con: an exception to your 'max 2'. Changes AGENTS.md and 2 skills."

The task's first question, whether a push that carries an owner's answer may be
made from the tenth round on, is answered yes: the question said that a late
answer can still change the pull request and is reviewed while an extra round
is left, and that every option keeps this.

## The work

- [AGENTS.md](../../AGENTS.md#pre-10-flow), item 3: from the tenth round's
  findings on, a push may carry an owner's answer as well as a real defect; one
  made after the twelfth round gets one round of its own, after which only a
  real defect is fixed.
- The `review-loop` skill's opening ("ten and at most two extra") and its
  "Stop", and the `pr-maintenance` skill's "Merge",
  which says a head pushed after the twelfth round merges unreviewed. That
  stays true of every other push.
- "Review round" in the [glossary](../glossary.md), and item 3 in the
  proposed file of [doc-t034.md](doc-t034.md), a copy from before PR #367:
  carry today's item 3 into it with the change.
- Settle whether a second late answer gets a round too.

PR #367 (DOC-T040) edited the same passages and gave low-risk pull requests
other rounds: read them as it left them.
