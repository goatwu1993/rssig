# BUILD-T061 build: Fail a pull request description and a task document over a word limit

Task detail for **BUILD-T061** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Source

On 2026-12-24 the coordinating session asked the owner "Which size limits shall
I add as tests? (You can pick several.)" and offered "Description: 200 lines",
"Task document: 600 words", "Lock AGENTS.md and skills" and "None for now". The
owner picked none and typed "pr desription word count, task word count".

The rest is the coordinating session's, not the owner's words: that the answer
means a limit in words for a pull request's description and for a task's
document, and not the lock; and the limits below. Those for a description and a task document it set from
its own measurement; the 50 words of a ledger line it chose without one. It
told the owner the three numbers the same day.

## The two checks

1. `make pr-check` fails a description over 1,200 words, and a ledger line over
   50 words.
   - Not counted in the 1,200: the "Review ledger" section and the verdict
     report, which is machine output.
   - It prints the count.
   - It also prints the description's length in characters and fails near
     GitHub's limit of 65,536. The session of PR #401 trimmed its description
     by hand four times.
   - Never cut: the owner's answers and what was decided without asking. Cut
     first: how the work went.
2. A repository test fails a file under `docs/tasks/` over 600 words.
   - The files that are longer when the test is added are listed as
     exceptions, as PR #423 lists decision entries.
   - An exception goes when its document is trimmed or its task is finished; a
     finished task's document is deleted (AGENTS.md, "Task tracking").

The `pr-maintenance` skill gets one sentence that names the limit.

## Measured

One count by a script of the coordinating session, 2026-12-24 16:28 UTC, on
main `398f901`.

The descriptions of 51 merged pull requests from #370, in words:

| Counted | Median | 75th percentile | 90th percentile | Largest |
|---|---|---|---|---|
| Whole | 835 | 1,886 | 2,155 | 8,934 (PR #401) |
| Without the review ledger | 461 | 1,130 | 1,633 | 7,000 |

12 of the 51 are over 1,200 words without the ledger.

The 87 task documents: median 321 words, 75th percentile 620, largest 11,204;
24 are over 600 words and 12 over 1,000.

## What the task decides

- How words are counted: the same way in both checks. A decision entry's limit
  counts a word as what white space separates
  ([Length and shape](../decisions.md#length-and-shape)).
- Whether the task scope's YAML block counts.
- How near to 65,536 characters the check fails.
- What a session does when a research result is longer than a task document may
  be: it keeps the facts and the names of the tests.

## Order and ask first

- `ask_first`: none. The task adds checks and changes no rule of who decides,
  of the review rounds or of what merges. The skill's sentence words a check
  more clearly.
- It touches `scripts/pr-check.sh` and `tests/repository`.
- It starts once AGENTS.md, "Pre-1.0 flow", item 3, has the words "the rebase
  list-only" (PR #427) and "the push prose-only" (the owner's answer of
  2026-12-24 on prose-only rounds): both pull requests change the same script.
  Neither is a task with an entry, so `make status` cannot show this wait.
