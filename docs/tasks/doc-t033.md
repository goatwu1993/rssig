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

- The `pr-maintenance` skill, "Titles and merge messages": the title comes from
  the entry's.
- [TODO.md](../../TODO.md#task-ids), "Task IDs": "with the scope and ID they
  make the PR title".
- The `take-task` skill, section 2 step 2: the draft's title is the commit's
  subject.
- The `pr-maintenance` skill says so already ("lowercase imperative, what
  the change does"): check that the four agree.

AGENTS.md holds no rule about titles any more (DOC-T034).
