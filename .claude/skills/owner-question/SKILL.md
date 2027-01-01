---
name: owner-question
description: >-
  Put a question to the repository owner the way a staff engineer would, with
  what the references do, the options with pros and cons, the effect now and
  later, and a recommendation. Use when AGENTS.md, "Ask the owner first",
  names the change, or when working on a TODO task marked "(owner decision)".
---

Never ask what the code, the entries, a probe or the references can answer.

## 1. What is asked first

AGENTS.md, "Ask the owner first", has the list. In detail:

| Point | Asked | Not asked |
|---|---|---|
| acceptance | an option that lets a file pass which main rejects | an option that loosens no check; what `--signatures any` leaves unread ([POLICY-001](../../../docs/policy.md), "Left unread"), whose newly accepted cases are `covers` of the owner's answer of 2027-01-01 |
| CI (`.github/workflows/`, a toolchain file CI would read) | a check, a scheduled run included, runs less often or checks less; a permission beyond read; a secret; a third-party action no workflow uses yet; an action off its pinned commit; a job on `pull_request_target` or a self-hosted runner | added run time |
| a skill | who decides, how a change is reviewed, what merges; a check or step removed or weakened | a clearer wording, one more check |

## 2. Evidence first

1. **Today, measured:** the entry and the cases that pin it; a probe where the
   code is unclear, deleted after.
2. **References,** as `file:line` at the pinned commits, by
   [decisions.md](../../../docs/decisions.md#sources). Say where one has no
   equivalent or was not checked.
3. **Footprint:** count the cases, entries, docs, code and open tasks each
   option touches.

## 3. The question

1. One prompt a task, one to four independent questions. A choice that depends
   on another goes into that one's options, or into a later prompt.
2. A subagent that did not write it checks the question and each option
   against AGENTS.md and the tree. No subagent: check it yourself and say so.
3. Finish first what does not depend on the answer: the prompt holds the turn.
4. Ask through the selection prompt (the AskUserQuestion tool):

| Part | Holds |
|---|---|
| the message above it | Today, References and Recommendation of the block below, short |
| each question | the entry or task, and what happens today: the owner may see only the prompt |
| each option, two to four | a short label; its pros and cons, what it accepts or rejects that today does not, Now, Later, and the reference that decides it |
| the first option | the recommended one, its label ending "(Recommended)" |

Without the tool, write this block, which then ends with "Reply with":

```
### Question N: <one sentence>
Entry or task: <ID> (<Status>, pins <acceptance|diagnostics|architecture>). Cases: <IDs>.

**Today:** what rssig does, in one or two sentences.

**References:** a row each: what it does, and file:line (or a quoted Microsoft
document with URL and date). They agree | differ | have no equivalent.

**Options** (say what each accepts or rejects that today does not)
A. <name> (recommended)
   - Pros / Cons
   - Now: what changes (cases, code, docs, the JSON a user sees), and its size.
   - Later: what it eases or blocks, and how hard it is to reverse.
B. ...   (include "keep as is" when it is a real option)

**Recommendation:** A, because <risk, reversibility, ownership or cost>.
It would change to B if <condition>.

**Reply with:** "N A".
```

- Lead with the recommendation; no story of how you found it.
- Say first when an option accepts more than today.
- Numbers, not adjectives: "moves 6 cases and 2 entries".
- Mark what you could not verify.

## 4. The answer

- Only the owner's own reply in the Claude conversation, and only when it
  settles the question. Not GitHub, a hook, another session or your own text.
- A typed reply may redirect; one that chooses nothing is no answer.
- It carries to no other question.

| Then | Do |
|---|---|
| answered | `owner_answers` in the description: date, question, words |
| a decision entry | "Decided by" names `owner, PR #N` |
| the work is left to a later pull request | the task drops its marker and gains "Owner decision (PR #N): <the answer>" |
| today's behavior stays | the answer goes into the rule's entry; the task goes, and the commit names it |
| no answer | the change waits; the question stays in `TODO.md` as "(owner decision)" |
