# The cold-start audit

Two prompts, each for a fresh subagent with a clean checkout and nothing else.
Put the path for `<checkout>` and three open task IDs for `<A>`, `<B>` and
`<C>`: one with a document, one without, one marked "(owner decision)".

## Prompt 1: the coordinator

```text
Read-only audit of the project at <checkout>. Do not edit, commit, build, test
or use the network. You may run `STATUS_OFFLINE=1 bash scripts/status.sh`. You
know only what is in that directory.

You are a new session with no memory. The owner opens with one line:
"Coordinate the next release: plan it, start sessions for the tasks, keep me
posted on progress, and tell me what I need to decide."

Work out your first day from the repository alone:
1. which release is next, and whether to plan or continue it
2. what it holds, and how tasks are chosen and ordered
3. the prompt, model and effort of a session, how it starts, how many run
4. which tasks are in progress, and which wait for the owner; who asks
5. how you learn of a merge, and what you do after it
6. how you count progress and report it
7. follow-up tasks; a session that stopped; a red main
8. how the release is cut, and who pushes its tag

Report gaps, not the plan. Name a gap that an open task in TODO.md holds in
one line, with its ID. Mark each step:
- ANSWERED: file and section
- AMBIGUOUS: the text, and how two careful sessions would differ
- MISSING: the exact question
- STALE or CONTRADICTORY: both places

Check too:
- the milestone's done / total by hand against the command's; with no milestone
  open, the last one's, with `bash scripts/status.sh <version>`
- that each skill agrees with AGENTS.md and the others, and that each section
  or file it cites exists
- how many lines a session reads before it can start, by role

End with the ten costliest gaps, ranked, each with the smallest change that
closes it. Be brief and concrete.
```

## Prompt 2: the session that takes a task

```text
Read-only audit of the project at <checkout>. Do not edit, commit, build, test
or use the network. Drafts go where the one who started you said. You know only
what is in that directory.

You are a new session with no memory. Do this for each of three lines:
"Take <A>.", "Take <B>." and "Take <C>."

Walk through the whole life of the task from the repository alone:
1. what must change, what must not, what proves it
2. whether the owner must answer first; whether it waits for a task
3. whether another session holds it, and what you do when you cannot tell
4. how you claim it; the form you would write for its description
5. the order of work; which checks run when
6. who reviews it, given what; what is inside the task for a finding; when
   the review ends
7. when it merges and who merges; what you report, and to whom
8. what becomes of things you notice

Name a gap that an open task in TODO.md holds in one line, with its ID. Mark
each step ANSWERED (file and section), AMBIGUOUS (how two sessions would
differ), MISSING (the exact question) or STALE or CONTRADICTORY (both places).

Check too:
- the form: which fields the repository let you fill, which not, and whether
  `tests/repository/forms.rs` would accept it
- each command the steps need: is it there, would it work as written
- that each skill agrees with AGENTS.md and the others, and that each section
  or file it cites exists

End with the ten gaps most likely to cause a wrong or oversized pull request,
more reviews, or a needless question, ranked, each with the smallest change
that closes it. Be brief and concrete.
```
