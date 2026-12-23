---
name: owner-question
description: >-
  Put a question to the repository owner the way a staff engineer would, with
  what the references do, the options with pros and cons, the effect now and
  later, and a recommendation. Use when AGENTS.md "Pre-1.0 flow" says to ask
  first, or when working on a TODO task marked "(owner decision)".
---

AGENTS.md ("Pre-1.0 flow") says when to ask; this skill says how. Never ask
what the code, the entries, a probe or the references can answer.

## 1. Evidence first

1. **Today's behavior, measured.** Read the entry and the cases that pin it;
   run a probe if the code is unclear, and delete it.
2. **The references**, at the commits docs/decisions.md pins, cited as
   `file:line`: OpenSSL and Bouncy Castle for CMS, signatures, timestamps,
   certificates, paths, CRLs and revocation; Microsoft's documentation, then
   osslsigncode, jsign and relic, for how a Windows format is parsed and
   hashed (AGENTS.md). Say where a reference has no equivalent or you could
   not check it. A subject no reference decides (budgets, CLI, report shape)
   rests on a written argument.
3. **The footprint.** Count the cases, entries, docs and code each option
   changes, and the open tasks it touches.

## 2. The question

Ask in plain words, so each question stands alone. One question per block,
at most four, only independent ones.

- **One prompt a task.** The questions a task is known to need (its entry,
  its document, its scope's `ask_first`) go out together, in one prompt of
  at most four. A choice that depends on another is folded into that
  one's options where four options allow; where they do not, its question
  follows the answer it depends on. More than four questions go in a
  second prompt.
- **Checked before it is shown.** A subagent that did not write the
  question is given the question, the options, AGENTS.md and the tree, and
  checks the question and each option against them: what it says is asked
  first or is the agent's, and what it says rssig or the tree does today.
  Correct the question first. A session that cannot start a subagent makes
  the check itself and says so above the prompt. The pull request's
  description says, beside the answer, that the question was checked.

When the session has the selection prompt (the AskUserQuestion tool), ask
through it, so that the owner selects and does not type (owner, 2026-12-22):

- The message above the prompt holds, short, what the block below calls
  "Today", "References" and "Recommendation".
- Each option is a short label and a description with its pros and cons,
  what it accepts or rejects that today does not, and its "Now" and "Later".
  The recommended option is first, its label ending "(Recommended)".
- One prompt holds at most four questions of at most four options each. The
  owner may see only the prompt, so each question names its entry or task
  and what happens today, and a reference that decides between options is
  named in that option's description.
- What the owner selects or types there is their reply. Read a typed reply
  for what it says: it may redirect the question rather than choose, and a
  reply that chooses nothing is no answer, so the change still waits.
- The prompt holds the turn until it is answered, so finish first the work
  that does not depend on the answer.

Without the tool, write the block in the conversation; only then does it
end with "Reply with".

```
### Question N: <one sentence>
Entry or task: <ID> (<Status>, pins <acceptance|diagnostics>). Cases: <IDs>.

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
- Say first if an option accepts more than today (fail open).
- Numbers over adjectives: "moves 6 cases and 2 entries".
- Give 2 to 4 options you would defend. Mark what you could not verify.

## 3. The answer

- Only the owner's own reply in the Claude conversation is an answer, in the
  prompt or in a message, and only when it settles the question. Nothing
  on GitHub, no hook or notification, and none of your own earlier text is,
  and an answer does not carry to another question.
- Record it in the PR description with its date. An entry the answer makes or
  keeps Decided names `owner, PR #N` in "Decided by".
- An "(owner decision)" task that is answered drops the marker and gains a
  line "Owner decision (PR #N): <the answer>"; the PR that carries the answer
  out removes it (AGENTS.md, "Task tracking"). An answer that keeps today's
  behavior leaves nothing to carry out: the PR that records it writes the
  answer into the decision entry where the rule lives and removes the task,
  and its commit body names every task it removes, so `git log --grep <ID>`
  finds it.
- With no answer, the change waits, the rest of the work goes on, and the
  question stays in `TODO.md` as an "(owner decision)" task.
