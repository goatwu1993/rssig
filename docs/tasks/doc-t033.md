# DOC-T033 docs: Say that a pull request's title says what changed and keeps the task ID

Task detail for **DOC-T033** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Owner decision

2026-12-23, in the Claude conversation. The owner typed an answer instead of
picking an option: "say what change but keep task id in title".

The options shown were:

- "Say what changed (Recommended)": "Nothing gets slower. The task gives the
  type and ID; the title says what the PR did. Pro: matches most merges; git
  history reads as results. Con: task and commit use different words (the ID
  links them). Changes AGENTS.md and TODO.md."
- "Keep the task's title": "Titles copy the task. Pro: same words in both
  places. Con: a task that starts 'Decide...' or 'Find why...' does not say
  what was done. Changes the pr-maintenance skill."

**How it is read** (the coordinating session's reading, not the owner's
words): the description of a title says what the pull request changed and does
not copy the task's title; the type, the scope and the task ID stay in the
title as today. That is the first option, with the ID said outright.

## The work

- [AGENTS.md](../../AGENTS.md#task-tracking), "Task tracking": "The entry's
  type and title make the PR title."
- [TODO.md](../../TODO.md#task-ids), "Task IDs": "with the scope and ID they
  make the PR title".
- The `take-task` skill, section 2 step 3: the draft's title is "made from
  the entry's type and title".
- The `pr-maintenance` skill says so already ("not the task's title copied"):
  check that the four agree.

PR #367 (DOC-T040) edited AGENTS.md too: read it as it left it.
