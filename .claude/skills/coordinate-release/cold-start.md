# The cold-start audit

Two prompts, each for a fresh subagent that is given a clean checkout and
nothing else: no conversation, no notes, no network. The checkout is of
`main`, or of the head of a change to AGENTS.md or a skill before it merges.
Put its path where `<checkout>` stands, and three open task IDs where `<A>`,
`<B>` and `<C>` stand: one whose document has a task scope, if any, one with
none, and one marked "(owner decision)". Each returns a gap report (the
`coordinate-release` skill, section 6).

## Prompt 1: the coordinator

```text
Read-only audit. A checkout of a project is at <checkout>. Do not edit,
commit, build or run tests; do not use the network. You may run
`STATUS_OFFLINE=1 bash scripts/status.sh`, which only reads. You know
nothing about this project beyond what is in that directory.

Imagine you are a new session with no memory. The repository owner opens
the conversation with exactly one line:

"Coordinate the next release: plan it, start sessions for the tasks, keep
me posted on progress, and tell me what I need to decide."

Using only what the repository says, work out what you would do, step by
step, for the first day: which release "the next release" is, and whether
you plan a new one or continue one that is open; how you learn what the
release should contain; how you choose and order tasks; what you tell a
session that takes a task (write the actual prompt) and which model and
effort you give it; how you start it; how many run at once; how you know
which tasks are already in progress; how you know what is waiting for the
owner and who asks; how you learn that a merge happened, with no memory of
the last report; what you do after each merge; how you count progress
(done / total) and report it; how you handle follow-up tasks; what you do
about a session that stopped; how a release is cut and who pushes its tag.

The deliverable is a gap report, not the plan. For every step say one of:
- ANSWERED: the repository tells you what to do; cite file and section.
- AMBIGUOUS: two careful sessions could act differently; cite the text and
  say how they would differ.
- MISSING: you would have to guess or ask the owner; write the exact
  question.
- STALE or CONTRADICTORY: two places disagree, or a document describes a
  state the tree shows is no longer true; cite both.

Also check:
- whether the milestone's task list and its done / total can be computed by
  a command; recount by hand from the files and say whether the command's
  count agrees, and what its lists overstate or leave out;
- whether anything says how the previous release was coordinated;
- how much a session must read before it can start, by role, in lines;
- rules that exist only as dated rulings scattered in prose;
- whether each skill contradicts AGENTS.md or another skill, and whether
  each section or file a skill cites exists.

End with the ten gaps that would cost the most (wrong work, duplicated
work, a wrong merge, or a question the repository should have answered),
ranked, each with the smallest change that closes it. Be concrete and
brief; no general advice.
```

## Prompt 2: the session that takes a task

```text
Read-only audit. A checkout of a project is at <checkout>. Do not edit,
commit, build or run tests; do not use the network. Write nothing inside
the checkout; drafts go where the one who started you said. You know
nothing about this project beyond what is in that directory.

Imagine you are a new session with no memory, and the only instruction you
get is one line. Do the exercise three times, for three lines:
"Take <A>.", "Take <B>." and "Take <C>."

For each, using only what the repository says, walk through the whole life
of the task: how you learn its scope (what must change, what must not,
which cases, fixtures and decision entries it touches, which checks prove
it); whether it needs the owner's answer first and how you would know;
whether another session already holds it, and what you do when you cannot
find out; whether it waits for another task; how you show that you hold
it; the order of work; which checks to run and when; how the pull request
is titled, described and kept; who reviews it, with which model, how many
rounds, what the reviewer is given and what counts as in scope for a
finding; when it may merge and who merges; what you report afterwards, and
to whom; what happens to things you notice along the way.

The deliverable is a gap report. For every step say one of ANSWERED (cite
file and section), AMBIGUOUS (cite the text and say how two sessions would
differ), MISSING (write the exact question) or STALE or CONTRADICTORY (cite
both places).

For each of the three tasks: quote its task scope and say whether a
reviewer handed it could tell that a given finding is inside or outside the
task, and whether each site it names still reads as it says. A task with no
task scope yet is expected (one is written when the task is taken): write
the one you would write, say which fields you could fill from the
repository and which you could not, and read the repository test that
checks a scope to say whether it would accept yours.

Also check: each command the steps give or need (list the pull requests,
push, open, edit, mark ready, read the checks, merge), and say which is
missing or would not work as written; whether each skill contradicts
AGENTS.md or another skill, and whether each section or file a skill cites
exists; how many lines you must read before the first edit.

End with the ten gaps most likely to cause a wrong or oversized pull
request, extra review rounds, or a question the repository should have
answered, ranked, each with the smallest change that closes it. Be concrete
and brief.
```
